#define NAPI_VERSION 8
#include <node_api.h>
#include <openssl/err.h>
#include <openssl/provider.h>
#include <openssl/evp.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#define CONTENT_MAX 65536u
#define PAYLOAD_MAX (512u*1024u)
#define META_MAX 65536u
#define SEG_MAX 97
#include "recipient-frame.h"

/* There is no CMS/private-key operation here. Certificates are explicit DER,
 * no lookup method/default path/URL/keychain is installed on this X509_STORE. */
static X509 *certificate(OSSL_LIB_CTX *ctx, Segment *s) {
 if(!s->n || s->n>65536)return NULL;
 const unsigned char *p=s->p;X509 *x=X509_new_ex(ctx,NULL);
 if(!x || !d2i_X509(&x,&p,(long)s->n) || p!=s->p+s->n){X509_free(x);return NULL;}
 unsigned char *canonical=NULL;int n=i2d_X509(x,&canonical);
 int valid=n>0&&(size_t)n==s->n&&!CRYPTO_memcmp(canonical,s->p,s->n);OPENSSL_free(canonical);
 if(!valid){X509_free(x);return NULL;}
 int count=X509_get_ext_count(x);
 if(count<0||count>64){X509_free(x);return NULL;}
 for(int i=0;i<count;i++)for(int j=0;j<i;j++)
  if(OBJ_cmp(X509_EXTENSION_get_object(X509_get_ext(x,i)),X509_EXTENSION_get_object(X509_get_ext(x,j)))==0){X509_free(x);return NULL;}
 return x;
}
static int cert_hash(OSSL_LIB_CTX *ctx,X509 *x,char out[65]) {
 EVP_MD *md=EVP_MD_fetch(ctx,"SHA256",NULL);unsigned char bytes[32];unsigned n=0;
 int valid=md&&X509_digest(x,md,bytes,&n)&&n==32;EVP_MD_free(md);if(valid)tohex(bytes,32,out);return valid;
}
static const char *check_one(Job *q,OSSL_LIB_CTX *ctx,char *facts,size_t cap) {
 if(strcmp(q->op,"policy")||strcmp(q->profile,"rsa-smime-encrypt-policy-v1")||q->count<4||strcmp(q->seg[0].role,"mailbox")||strcmp(q->seg[1].role,"time")||strcmp(q->seg[2].role,"recipient"))return "protocol";
 Segment *address=&q->seg[0],*timestamp=&q->seg[1];char mailbox[255];
 if(!address->n||address->n>254)return "mailbox";
 unsigned at=0;for(size_t i=0;i<address->n;i++){
  unsigned char b=address->p[i];if(b=='@')at++;
  if(!b||!((b>='a'&&b<='z')||(b>='0'&&b<='9')||strchr(".!#$%&'*+/=?^_`{|}~-@",b)))return "mailbox";
 }
 if(at!=1||address->p[0]=='@'||address->p[address->n-1]=='@')return "mailbox";
 memcpy(mailbox,address->p,address->n);mailbox[address->n]=0;
 if(!timestamp->n||timestamp->n>10)return "protocol";
 uint64_t seconds=0;for(size_t i=0;i<timestamp->n;i++){unsigned char b=timestamp->p[i];if(b<'0'||b>'9'||(i==0&&b=='0'&&timestamp->n!=1))return "protocol";seconds=seconds*10+(b-'0');}
 if(seconds<1577836800ULL||seconds>4102444800ULL)return "protocol";
 X509 *leaf=NULL;X509_STORE *store=NULL;X509_STORE_CTX *verify=NULL;STACK_OF(X509) *untrusted=NULL,*evaluated=NULL;
 const char *error="crypto";unsigned anchors=0,intermediates=0;int saw_intermediate=0;char hashes[33][65];unsigned hash_count=0;
 leaf=certificate(ctx,&q->seg[2]);if(!leaf){error="identity";goto end;}
 /* X509_check_ca may return0 when CA:TRUE conflicts with its keyUsage. That
  * still must never make this certificate an encryption end-entity. */
 int basic_index=X509_get_ext_by_NID(leaf,NID_basic_constraints,-1);
 if(basic_index>=0){BASIC_CONSTRAINTS *basic=X509_get_ext_d2i(leaf,NID_basic_constraints,NULL,NULL);int forbidden=!basic||basic->ca||basic->pathlen!=NULL;BASIC_CONSTRAINTS_free(basic);if(forbidden){error="policy";goto end;}}
 EVP_PKEY *key=X509_get0_pubkey(leaf);
 if(!key||!EVP_PKEY_is_a(key,"RSA")||EVP_PKEY_get_bits(key)<2048||EVP_PKEY_get_bits(key)>8192||X509_check_ca(leaf)!=0){error="policy";goto end;}
 if(X509_check_email(leaf,mailbox,address->n,0)!=1){error="mailbox";goto end;}
 if(X509_check_purpose(leaf,X509_PURPOSE_SMIME_ENCRYPT,0)!=1){error="policy";goto end;}
 uint32_t usage=X509_get_key_usage(leaf),extended=X509_get_extended_key_usage(leaf);
 if((usage!=UINT32_MAX&&!(usage&KU_KEY_ENCIPHERMENT))||(extended!=UINT32_MAX&&!(extended&XKU_SMIME))){error="policy";goto end;}
 if(!cert_hash(ctx,leaf,hashes[hash_count++]))goto end;
 store=X509_STORE_new();untrusted=sk_X509_new_null();verify=X509_STORE_CTX_new_ex(ctx,NULL);
 if(!store||!untrusted||!verify)goto end;
 for(unsigned i=3;i<q->count;i++){
  int root=!strcmp(q->seg[i].role,"anchor"),intermediate=!strcmp(q->seg[i].role,"intermediate");
  if((!root&&!intermediate)||(root&&saw_intermediate)||(root&&++anchors>16)||(intermediate&&++intermediates>16)){error="protocol";goto end;}
  if(intermediate)saw_intermediate=1;
  X509 *x=certificate(ctx,&q->seg[i]);if(!x){error="identity";goto end;}
  char fingerprint[65];if(!cert_hash(ctx,x,fingerprint)){X509_free(x);goto end;}
  for(unsigned j=0;j<hash_count;j++)if(!strcmp(hashes[j],fingerprint)){X509_free(x);error="identity";goto end;}
  if(hash_count>=33){X509_free(x);error="limit";goto end;}strcpy(hashes[hash_count++],fingerprint);
  if(root){if(X509_check_ca(x)<=0||!X509_STORE_add_cert(store,x)){X509_free(x);error="chain";goto end;}X509_free(x);}
  else if(!sk_X509_push(untrusted,x)){X509_free(x);goto end;}
 }
 if(!anchors){error="chain";goto end;}
 if(!X509_STORE_CTX_init(verify,store,leaf,untrusted)||!X509_STORE_CTX_set_purpose(verify,X509_PURPOSE_SMIME_ENCRYPT))goto end;
 X509_VERIFY_PARAM *param=X509_STORE_CTX_get0_param(verify);
 if(!param||!X509_VERIFY_PARAM_set_flags(param,X509_V_FLAG_X509_STRICT|X509_V_FLAG_PARTIAL_CHAIN|X509_V_FLAG_TRUSTED_FIRST)||!X509_VERIFY_PARAM_set1_email(param,mailbox,address->n))goto end;
 X509_VERIFY_PARAM_set_auth_level(param,2);X509_VERIFY_PARAM_set_depth(param,16);X509_VERIFY_PARAM_set_time(param,(time_t)seconds);
 if(X509_verify_cert(verify)!=1){error="chain";goto end;}
 evaluated=X509_STORE_CTX_get1_chain(verify);int count=evaluated?sk_X509_num(evaluated):0;
 if(count<2||count>18){error="chain";goto end;}
 int pos=snprintf(facts,cap,"{\"chain\":\"valid\",\"purpose\":\"smime-encrypt\",\"mailbox\":\"%s\",\"fingerprint\":\"%s\",\"checkedAt\":%llu,\"revocation\":\"not-checked\",\"chainFingerprints\":[",mailbox,hashes[0],(unsigned long long)seconds);
 if(pos<0||(size_t)pos>=cap)goto end;
 for(int i=0;i<count;i++){
  char fingerprint[65];if(!cert_hash(ctx,sk_X509_value(evaluated,i),fingerprint))goto end;
  int n=snprintf(facts+pos,cap-(size_t)pos,"%s\"%s\"",i?",":"",fingerprint);if(n<0||(size_t)n>=cap-(size_t)pos)goto end;pos+=n;
 }
 if((size_t)pos+3>=cap)goto end;strcpy(facts+pos,"]}");error=NULL;
end:
 sk_X509_pop_free(evaluated,X509_free);X509_STORE_CTX_free(verify);X509_STORE_free(store);sk_X509_pop_free(untrusted,X509_free);X509_free(leaf);ERR_clear_error();return error;
}
static const char *check(Job *q,OSSL_LIB_CTX *ctx,char *facts,size_t cap) {
 if(q->count<4||strcmp(q->seg[0].role,"time")||strcmp(q->op,"policy")||strcmp(q->profile,"rsa-smime-encrypt-policy-v1"))return "protocol";
 unsigned pair_end=1,recipients=0;
 while(pair_end<q->count&&!strcmp(q->seg[pair_end].role,"mailbox")){
  if(pair_end+1>=q->count||strcmp(q->seg[pair_end+1].role,"recipient")||++recipients>32)return "protocol";
  for(unsigned i=1;i<pair_end;i+=2)if(q->seg[i].n==q->seg[pair_end].n&&!memcmp(q->seg[i].p,q->seg[pair_end].p,q->seg[i].n))return "protocol";
  pair_end+=2;
 }
 if(!recipients||pair_end==q->count||q->count-pair_end>32)return "protocol";
 size_t used=0;int n=snprintf(facts,cap,"{\"recipients\":[");if(n<0||(size_t)n>=cap)return "limit";used=(size_t)n;
 for(unsigned i=1;i<pair_end;i+=2){
  Job one=*q;one.count=3;one.seg[0]=q->seg[i];one.seg[1]=q->seg[0];one.seg[2]=q->seg[i+1];
  for(unsigned j=pair_end;j<q->count;j++)one.seg[one.count++]=q->seg[j];
  char result[4096];const char *error=check_one(&one,ctx,result,sizeof result);if(error)return error;
  n=snprintf(facts+used,cap-used,"%s%s",i==1?"":",",result);if(n<0||(size_t)n>=cap-used)return "limit";used+=(size_t)n;
 }
 if(used+3>=cap)return "limit";strcpy(facts+used,"]}");return NULL;
}
static int output(Job *q,OSSL_LIB_CTX *ctx,const char *error,const char *facts) {
 char header[META_MAX],sha[65];const unsigned char *data=NULL;size_t size=0;
 if(!error&&!digest(ctx,data,size,sha))return 0;
 int n=error?snprintf(header,sizeof header,"{\"v\":1,\"jobId\":\"%s\",\"operation\":\"policy\",\"profile\":\"rsa-smime-encrypt-policy-v1\",\"inputDigest\":\"%s\",\"state\":\"failed\",\"errorCode\":\"%s\"}",uuid(q->id)?q->id:"00000000-0000-0000-0000-000000000000",hex64(q->digest)?q->digest:"",error):snprintf(header,sizeof header,"{\"v\":1,\"jobId\":\"%s\",\"operation\":\"policy\",\"profile\":\"rsa-smime-encrypt-policy-v1\",\"inputDigest\":\"%s\",\"state\":\"complete\",\"resultDigest\":\"%s\",\"resultLength\":%zu,\"facts\":%s}",q->id,q->digest,sha,size,facts);
 if(n<=0||(size_t)n>=sizeof header)return 0;unsigned char prefix[12];memcpy(prefix,"RCP1",4);put32(prefix+4,(uint32_t)n);put32(prefix+8,(uint32_t)size);
 return ioall(4,prefix,12,1)&&ioall(4,header,(size_t)n,1)&&(!size||ioall(4,(void*)data,size,1));
}
static napi_value run(napi_env env,napi_callback_info info) {
 (void)info;Job job={0};char facts[60000]="{}";const char *error="crypto";
 OSSL_LIB_CTX *ctx=OSSL_LIB_CTX_new();OSSL_PROVIDER *provider=ctx?OSSL_PROVIDER_load(ctx,"default"):NULL;
 if(ctx&&provider){if(!readjob(&job)||!binding(ctx,&job))error="protocol";else error=check(&job,ctx,facts,sizeof facts);}
 int written=output(&job,ctx,error,facts);OPENSSL_clear_free(job.payload,job.bytes);OSSL_PROVIDER_unload(provider);OPENSSL_thread_stop_ex(ctx);OSSL_LIB_CTX_free(ctx);ERR_clear_error();close(3);close(4);
 napi_value result;napi_get_boolean(env,written&&!error,&result);return result;
}
static napi_value init(napi_env env,napi_value exports) {napi_value fn;napi_create_function(env,"runJob",NAPI_AUTO_LENGTH,run,NULL,&fn);napi_set_named_property(env,exports,"runJob",fn);return exports;}
NAPI_MODULE(NODE_GYP_MODULE_NAME,init)
