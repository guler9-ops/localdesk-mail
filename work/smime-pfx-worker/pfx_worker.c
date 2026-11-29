#define NAPI_VERSION 8
#include <node_api.h>
#include <openssl/cms.h>
#include <openssl/pkcs12.h>
#include <openssl/err.h>
#include <openssl/provider.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#define CONTENT_MAX (20u*1024u*1024u)
#define PFX_MAX (1u*1024u*1024u)
#define PAYLOAD_MAX (32u*1024u*1024u)
#define RESULT_MAX (24u*1024u*1024u)
#define META_MAX 32768u
#define PROP "provider=default"
typedef struct {char role[24],sha[65];size_t n;unsigned char*p;} Segment;
typedef struct {char id[37],op[16],profile[64],mailbox[255],selected[65],pfxdigest[65],digest[65];Segment seg[3];unsigned count;unsigned char*payload;size_t bytes;} Job;
typedef struct {const char*p,*end;} Json;
typedef struct {unsigned char*p;size_t n;int limit;} Quarantine;
typedef struct {const unsigned char*p,*end;} Der;
static int ws(Json*j){
  while(j->p<j->end&&(*j->p==' '||*j->p=='\n'||*j->p=='\r'||*j->p=='\t'))j->p++;
  return j->p<j->end;
}

static int ch(Json*j,char c){
  ws(j);
  if(j->p==j->end||*j->p!=c)return 0;
  j->p++;
  return 1;
}

static int str(Json*j,char*out,size_t cap){
  if(!ch(j,'"'))return 0;
  size_t n=0;
  while(j->p<j->end&&*j->p!='"'){
    unsigned char c=*j->p++;
    if(c<32||c>126||c=='\\'||n+1>=cap)return 0;
    out[n++]=c;
  }
  if(j->p==j->end)return 0;
  j->p++;
  out[n]=0;
  return 1;
}

static int key(Json*j,const char*k){
  char b[48];
  return str(j,b,sizeof b)&&!strcmp(b,k)&&ch(j,':');
}

static int number(Json*j,size_t*out){
  ws(j);
  if(j->p==j->end||*j->p<'0'||*j->p>'9')return 0;
  size_t n=0;
  int zero=*j->p=='0';
  unsigned digits=0;
  while(j->p<j->end&&*j->p>='0'&&*j->p<='9'){
    if(++digits>10||n>(SIZE_MAX-9)/10)return 0;
    n=n*10+(*j->p++-'0');
  }
  if(zero&&digits>1)return 0;
  *out=n;
  return 1;
}

static int hex64(const char*s){
  if(strlen(s)!=64)return 0;
  for(int i=0;i<64;i++)if(!((s[i]>='0'&&s[i]<='9')||(s[i]>='a'&&s[i]<='f')))return 0;
  return 1;
}

static int uuid(const char*s){
  if(strlen(s)!=36)return 0;
  for(int i=0;i<36;i++){
    if(i==8||i==13||i==18||i==23){
      if(s[i]!='-')return 0;
    }
    else if(!((s[i]>='0'&&s[i]<='9')||(s[i]>='a'&&s[i]<='f')))return 0;
  }
  return 1;
}

static uint32_t be32(const unsigned char*p){
  return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];
}

static void put32(unsigned char*p,uint32_t n){
  p[0]=n>>24;
  p[1]=n>>16;
  p[2]=n>>8;
  p[3]=n;
}

static int ioall(int fd,void*v,size_t n,int writing){
  unsigned char*p=v;
  while(n){
    ssize_t got=writing?write(fd,p,n):read(fd,p,n);
    if(got<0&&errno==EINTR)continue;
    if(got<=0)return 0;
    p+=got;
    n-=got;
  }
  return 1;
}

static void tohex(const unsigned char*p,unsigned n,char*out){
  const char*h="0123456789abcdef";
  for(unsigned i=0;i<n;i++){
    out[2*i]=h[p[i]>>4];
    out[2*i+1]=h[p[i]&15];
  }
  out[2*n]=0;
}

static int digest(OSSL_LIB_CTX*ctx,const void*p,size_t n,char*out){
 unsigned char d[32];unsigned int length=0;int ok=0;
 OSSL_PROVIDER*provider=OSSL_PROVIDER_load(ctx,"default");
 EVP_MD*md=EVP_MD_fetch(ctx,"SHA256","provider=default");
 EVP_MD_CTX*m=EVP_MD_CTX_new();
 if(provider&&md&&m&&EVP_MD_get0_provider(md)==provider&&EVP_DigestInit_ex2(m,md,NULL)==1&&EVP_DigestUpdate(m,p,n)==1&&EVP_DigestFinal_ex(m,d,&length)==1&&length==32){tohex(d,32,out);ok=1;}
 OPENSSL_cleanse(d,sizeof d);EVP_MD_CTX_free(m);EVP_MD_free(md);OSSL_PROVIDER_unload(provider);return ok;
}

static int bio_create(BIO*b){
  BIO_set_init(b,1);
  BIO_set_data(b,NULL);
  return 1;
}

static int bio_destroy(BIO*b){
  (void)b;
  return 1;
}

static int bio_write(BIO*b,const char*p,int n){
  Quarantine*q=BIO_get_data(b);
  if(n<0||(size_t)n>CONTENT_MAX-q->n){
    q->limit=1;
    return -1;
  }
  memcpy(q->p+q->n,p,n);
  q->n+=n;
  return n;
}

static long bio_ctrl(BIO*b,int cmd,long n,void*p){
  (void)b;
  (void)n;
  (void)p;
  return cmd==BIO_CTRL_FLUSH?1:0;
}

static BIO*new_quarantine(Quarantine*q,BIO_METHOD**method){
  *method=BIO_meth_new(BIO_TYPE_SOURCE_SINK|BIO_get_new_index(),"private-bounded-quarantine");
  if(!*method)return NULL;
  if(!BIO_meth_set_create(*method,bio_create)||!BIO_meth_set_destroy(*method,bio_destroy)||!BIO_meth_set_write(*method,bio_write)||!BIO_meth_set_ctrl(*method,bio_ctrl))return NULL;
  BIO*b=BIO_new(*method);
  if(b)BIO_set_data(b,q);
  return b;
}

static int rsa_cert(X509*x){
  EVP_PKEY*k=x?X509_get0_pubkey(x):NULL;
  return k&&EVP_PKEY_is_a(k,"RSA")&&EVP_PKEY_get_bits(k)>=2048;
}

static int tlv(Der*d,int tag,Der*out){
  if(d->p==d->end||*d->p++!=tag||d->p==d->end)return 0;
  size_t n=*d->p++;
  if(n&128){
    unsigned k=n&127;
    if(!k||k>4||(size_t)(d->end-d->p)<k||!d->p[0])return 0;
    n=0;
    for(unsigned i=0;i<k;i++)n=(n<<8)|*d->p++;
    if(n<128)return 0;
  }
  if(n>(size_t)(d->end-d->p))return 0;
  out->p=d->p;
  out->end=d->p+n;
  d->p+=n;
  return 1;
}

static int eq(Der*d,const unsigned char*p,size_t n){
  return (size_t)(d->end-d->p)==n&&!memcmp(d->p,p,n);
}

static int auth_profile(Segment*s,int bits){
  Der d={
    s->p,s->p+s->n
  }
  ,seq,oid,explicit,ae,ver,recips,eci,ctype,alg,aoid,params,nonce,taglen,encrypted,tag;
  static const unsigned char auth[]={
    0x2a,0x86,0x48,0x86,0xf7,0x0d,1,9,16,1,23
  }
  ,data[]={
    0x2a,0x86,0x48,0x86,0xf7,0x0d,1,7,1
  }
  ,aes128[]={
    0x60,0x86,0x48,1,0x65,3,4,1,6
  }
  ,aes256[]={
    0x60,0x86,0x48,1,0x65,3,4,1,46
  }
  ,zero[]={
    0
  }
  ,sixteen[]={
    16
  }
  ;
  return tlv(&d,0x30,&seq)&&d.p==d.end&&tlv(&seq,6,&oid)&&eq(&oid,auth,sizeof auth)&&tlv(&seq,0xa0,&explicit)&&seq.p==seq.end&&tlv(&explicit,0x30,&ae)&&explicit.p==explicit.end&&tlv(&ae,2,&ver)&&eq(&ver,zero,1)&&tlv(&ae,0x31,&recips)&&recips.p<recips.end&&tlv(&ae,0x30,&eci)&&tlv(&eci,6,&ctype)&&eq(&ctype,data,sizeof data)&&tlv(&eci,0x30,&alg)&&tlv(&alg,6,&aoid)&&eq(&aoid,bits==128?aes128:aes256,sizeof aes128)&&tlv(&alg,0x30,&params)&&alg.p==alg.end&&tlv(&params,4,&nonce)&&(nonce.end-nonce.p)==12&&tlv(&params,2,&taglen)&&eq(&taglen,sixteen,1)&&params.p==params.end&&tlv(&eci,0x80,&encrypted)&&eci.p==eci.end&&tlv(&ae,4,&tag)&&(tag.end-tag.p)==16&&ae.p==ae.end;
}

static int signature_profile(CMS_ContentInfo*c,int detached){
  if(OBJ_obj2nid(CMS_get0_eContentType(c))!=NID_pkcs7_data)return 0;
  if(OBJ_obj2nid(CMS_get0_type(c))!=NID_pkcs7_signed||CMS_is_detached(c)!=detached)return 0;
  STACK_OF(CMS_SignerInfo)*sis=CMS_get0_SignerInfos(c);
  if(!sis||sk_CMS_SignerInfo_num(sis)!=1)return 0;
  X509_ALGOR*dig=NULL,*sig=NULL;
  CMS_SignerInfo_get0_algs(sk_CMS_SignerInfo_value(sis,0),NULL,NULL,&dig,&sig);
  const ASN1_OBJECT*d=NULL,*s=NULL;
  X509_ALGOR_get0(&d,NULL,NULL,dig);
  X509_ALGOR_get0(&s,NULL,NULL,sig);
  int sn=OBJ_obj2nid(s);
  return OBJ_obj2nid(d)==NID_sha256&&(sn==NID_rsaEncryption||sn==NID_sha256WithRSAEncryption);
}

static int serialise(CMS_ContentInfo*c,unsigned char**out,size_t*n){
  int len=i2d_CMS_ContentInfo(c,NULL);
  if(len<=0||(unsigned)len>PAYLOAD_MAX)return 0;
  *out=OPENSSL_malloc((size_t)len);
  if(!*out)return 0;
  unsigned char*p=*out;
  if(i2d_CMS_ContentInfo(c,&p)!=len){
    OPENSSL_free(*out);
    *out=NULL;
    return 0;
  }
  *n=(size_t)len;
  return 1;
}
/* SCM2 and PFX policy below. No PKCS12_parse, no private key encoder/export. */
static int parse_job(Job*q,const char*p,size_t n){Json j={p,p+n};size_t v;
 if(!ch(&j,'{')||!key(&j,"v")||!number(&j,&v)||v!=2||!ch(&j,',')||!key(&j,"jobId")||!str(&j,q->id,sizeof q->id)||!uuid(q->id)||!ch(&j,',')||!key(&j,"operation")||!str(&j,q->op,sizeof q->op)||!ch(&j,',')||!key(&j,"profile")||!str(&j,q->profile,sizeof q->profile)||!ch(&j,',')||!key(&j,"mailbox")||!str(&j,q->mailbox,sizeof q->mailbox)||!ch(&j,',')||!key(&j,"selectedFingerprint")||!str(&j,q->selected,sizeof q->selected)||!ch(&j,',')||!key(&j,"pfxDigest")||!str(&j,q->pfxdigest,sizeof q->pfxdigest)||!hex64(q->pfxdigest)||!ch(&j,',')||!key(&j,"segments")||!ch(&j,'['))return 0;
 do{if(q->count>=3)return 0;Segment*t=&q->seg[q->count++];if(!ch(&j,'{')||!key(&j,"role")||!str(&j,t->role,sizeof t->role)||!ch(&j,',')||!key(&j,"length")||!number(&j,&t->n)||t->n>RESULT_MAX||!ch(&j,',')||!key(&j,"sha256")||!str(&j,t->sha,sizeof t->sha)||!hex64(t->sha)||!ch(&j,'}'))return 0;ws(&j);if(j.p<j.end&&*j.p==','){j.p++;continue;}break;}while(1);
 return ch(&j,']')&&ch(&j,',')&&key(&j,"inputDigest")&&str(&j,q->digest,sizeof q->digest)&&hex64(q->digest)&&ch(&j,'}')&&!ws(&j);
}
static int read_job(Job*q){unsigned char h[12];if(!ioall(3,h,12,0)||memcmp(h,"SCM2",4))return 0;size_t m=be32(h+4),n=be32(h+8);if(!m||m>META_MAX||n>PAYLOAD_MAX)return 0;char*meta=OPENSSL_malloc(m);if(!meta)return 0;int ok=ioall(3,meta,m,0)&&parse_job(q,meta,m);OPENSSL_clear_free(meta,m);if(!ok)return 0;size_t total=0;for(unsigned i=0;i<q->count;i++){if(q->seg[i].n>n-total)return 0;total+=q->seg[i].n;}if(total!=n)return 0;q->bytes=n;q->payload=OPENSSL_malloc(n?n:1);if(!q->payload||!ioall(3,q->payload,n,0))return 0;total=0;for(unsigned i=0;i<q->count;i++){q->seg[i].p=q->payload+total;total+=q->seg[i].n;}unsigned char extra;ssize_t got;do{got=read(3,&extra,1);}while(got<0&&errno==EINTR);return got==0;}
static int bound(OSSL_LIB_CTX*ctx,Job*q){char b[8192];int n=snprintf(b,sizeof b,"SCM2%c%s%c%s%c%s%c%s%c%s%c%s%c",0,q->op,0,q->profile,0,q->id,0,q->mailbox,0,q->selected,0,q->pfxdigest,0);for(unsigned i=0;i<q->count;i++){char d[65];Segment*t=&q->seg[i];if(!digest(ctx,t->p,t->n,d)||strcmp(d,t->sha))return 0;int z=snprintf(b+n,sizeof b-(size_t)n,"%s%c%zu%c%s\n",t->role,0,t->n,0,t->sha);if(z<0||(size_t)z>=sizeof b-(size_t)n)return 0;n+=z;}char actual[65];return digest(ctx,b,n,actual)&&!strcmp(actual,q->digest);}
static int utf8_password(const unsigned char*p,size_t n){if(!n||n>1024)return 0;for(size_t i=0;i<n;){uint32_t c=p[i++];unsigned more=0;if(!c)return 0;if(c<0x80)continue;if(c>=0xc2&&c<=0xdf){c&=31;more=1;}else if(c>=0xe0&&c<=0xef){c&=15;more=2;}else if(c>=0xf0&&c<=0xf4){c&=7;more=3;}else return 0;if(more>n-i)return 0;for(unsigned k=0;k<more;k++){if((p[i]&0xc0)!=0x80)return 0;c=(c<<6)|(p[i++]&63);}if((more==1&&c<0x80)||(more==2&&c<0x800)||(more==3&&c<0x10000)||c>0x10ffff||(c>=0xd800&&c<=0xdfff))return 0;}return 1;}
static int mailbox_ok(const char*p){size_t n=strlen(p);const char*at=strchr(p,'@');if(!n||n>254||!at||strchr(at+1,'@'))return 0;size_t local=(size_t)(at-p);if(!local||local>64||p[0]=='.'||p[local-1]=='.')return 0;for(size_t i=0;i<local;i++){unsigned char c=p[i];if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||strchr(".!#$%&'*+-/=?^_`{|}~",c))||(i&&c=='.'&&p[i-1]=='.'))return 0;}size_t label=0;int dots=0;for(const char*x=at+1;;x++){unsigned char c=*x;if(c=='.'||!c){if(!label||label>63||x[-1]=='-')return 0;if(!c)break;dots++;label=0;}else{if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='-')||(!label&&c=='-'))return 0;label++;}}return dots>0;}
static int stage(const char*s){return ioall(2,(void*)s,strlen(s),1);}
static int der_uint(Der*d,uint64_t*out){Der v;if(!tlv(d,2,&v)||v.p==v.end||(v.p[0]&128)||(v.end-v.p)>9||((v.end-v.p)>1&&v.p[0]==0&&!(v.p[1]&128)))return 0;uint64_t n=0;for(const unsigned char*p=v.p;p<v.end;p++){if(n>UINT64_MAX/256)return 0;n=(n<<8)|*p;}*out=n;return 1;}
static int oid(Der*d,const char*hex){Der o;if(!tlv(d,6,&o))return 0;size_t n=strlen(hex)/2;if((size_t)(o.end-o.p)!=n)return 0;for(size_t i=0;i<n;i++){unsigned value=0;if(sscanf(hex+2*i,"%2x",&value)!=1||o.p[i]!=value)return 0;}return 1;}
static int alg_sha256(Der*d){Der s;if(!tlv(d,0x30,&s)||!oid(&s,"608648016503040201"))return 0;if(s.p<s.end){Der null;if(!tlv(&s,5,&null)||null.p!=null.end)return 0;}return s.p==s.end;}
typedef struct {OSSL_LIB_CTX*ctx;OSSL_PROVIDER*provider;uint64_t work;unsigned safes,bags,keybags,certbags,nodes;const char*error;} Engine;
static int charge(Engine*e,uint64_t iterations){if(iterations<2048||iterations>200000||iterations>1000000-e->work){e->error="limit";return 0;}e->work+=iterations;return 1;}
static int provider_ok(const OSSL_PROVIDER*p,Engine*e){return p&&p==e->provider;}
static int pfx_mac(Engine*e,Der auth,Der mac,Segment*password){Der info,got,salt;uint64_t it=1;if(!tlv(&mac,0x30,&info)||!alg_sha256(&info)||!tlv(&info,4,&got)||got.end-got.p!=32||info.p!=info.end||!tlv(&mac,4,&salt)||salt.end-salt.p<8||salt.end-salt.p>64)return -1;if(mac.p<mac.end&&!der_uint(&mac,&it))return -1;if(mac.p!=mac.end||!charge(e,it))return -1;
 EVP_KDF*kdf=NULL;EVP_KDF_CTX*kd=NULL;EVP_MAC*hmac=NULL;EVP_MAC_CTX*hc=NULL;unsigned char*uni=NULL,keybytes[32],result[32];int un=0,id=3,ok=-2;size_t outlen=0;uni=OPENSSL_utf82uni((const char*)password->p,(int)password->n,NULL,&un);if(!uni||un<2||un>2050||uni[un-1]||uni[un-2])goto end;
 kdf=EVP_KDF_fetch(e->ctx,"PKCS12KDF",PROP);hmac=EVP_MAC_fetch(e->ctx,"HMAC",PROP);if(!kdf||!hmac||!provider_ok(EVP_KDF_get0_provider(kdf),e)||!provider_ok(EVP_MAC_get0_provider(hmac),e))goto end;kd=EVP_KDF_CTX_new(kdf);hc=EVP_MAC_CTX_new(hmac);if(!kd||!hc)goto end;
 OSSL_PARAM kp[]={OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD,uni,(size_t)un),OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,(void*)salt.p,(size_t)(salt.end-salt.p)),OSSL_PARAM_construct_uint64(OSSL_KDF_PARAM_ITER,&it),OSSL_PARAM_construct_int(OSSL_KDF_PARAM_PKCS12_ID,&id),OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,"SHA256",0),OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_PROPERTIES,PROP,0),OSSL_PARAM_construct_end()};
 OSSL_PARAM hp[]={OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST,"SHA256",0),OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_PROPERTIES,PROP,0),OSSL_PARAM_construct_end()};
 if(!stage("pfx-mac-check\n")||EVP_KDF_derive(kd,keybytes,32,kp)<=0||EVP_MAC_init(hc,keybytes,32,hp)<=0||EVP_MAC_update(hc,auth.p,(size_t)(auth.end-auth.p))<=0||EVP_MAC_final(hc,result,&outlen,32)<=0||outlen!=32)goto end;ok=CRYPTO_memcmp(result,got.p,32)==0;if(ok==1&&!stage("pfx-mac-ok\n"))ok=-2;
 end:OPENSSL_clear_free(uni,un>0?(size_t)un:0);OPENSSL_cleanse(keybytes,32);OPENSSL_cleanse(result,32);EVP_KDF_CTX_free(kd);EVP_KDF_free(kdf);EVP_MAC_CTX_free(hc);EVP_MAC_free(hmac);if(ok<0)e->error="crypto";return ok;
}
typedef struct {Der salt,iv;uint64_t iterations;} PBE;
static int pbe_params(Der alg,PBE*p){Der outer,params,kd,kp,enc,prf;uint64_t length=32;if(!tlv(&alg,0x30,&outer)||alg.p!=alg.end||!oid(&outer,"2a864886f70d01050d")||!tlv(&outer,0x30,&params)||outer.p!=outer.end||!tlv(&params,0x30,&kd)||!oid(&kd,"2a864886f70d01050c")||!tlv(&kd,0x30,&kp)||kd.p!=kd.end||!tlv(&kp,4,&p->salt)||p->salt.end-p->salt.p<8||p->salt.end-p->salt.p>64||!der_uint(&kp,&p->iterations))return 0;if(kp.p<kp.end&&*kp.p==2&&!der_uint(&kp,&length))return 0;if(length!=32||!tlv(&kp,0x30,&prf)||!oid(&prf,"2a864886f70d0209"))return 0;if(prf.p<prf.end){Der n;if(!tlv(&prf,5,&n)||n.p!=n.end)return 0;}return prf.p==prf.end&&kp.p==kp.end&&tlv(&params,0x30,&enc)&&oid(&enc,"60864801650304012a")&&tlv(&enc,4,&p->iv)&&p->iv.end-p->iv.p==16&&enc.p==enc.end&&params.p==params.end;}
static unsigned char*decrypt_pbe(Engine*e,Der algorithm,Der ciphertext,Segment*password,size_t*n){PBE p;*n=0;if(!pbe_params(algorithm,&p))return NULL;if(!charge(e,p.iterations))return NULL;if(ciphertext.p==ciphertext.end||(ciphertext.end-ciphertext.p)%16||(size_t)(ciphertext.end-ciphertext.p)>PFX_MAX)return NULL;
 EVP_KDF*kdf=EVP_KDF_fetch(e->ctx,"PBKDF2",PROP);EVP_KDF_CTX*kd=NULL;EVP_CIPHER*cipher=EVP_CIPHER_fetch(e->ctx,"AES-256-CBC",PROP);EVP_CIPHER_CTX*cc=NULL;unsigned char keybytes[32],*out=NULL;int got=0,tail=0,pkcs5=1;size_t size=(size_t)(ciphertext.end-ciphertext.p);
 if(!kdf||!cipher||!provider_ok(EVP_KDF_get0_provider(kdf),e)||!provider_ok(EVP_CIPHER_get0_provider(cipher),e))goto end;kd=EVP_KDF_CTX_new(kdf);cc=EVP_CIPHER_CTX_new();out=OPENSSL_malloc(size+16);if(!kd||!cc||!out)goto end;
 OSSL_PARAM params[]={OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD,password->p,password->n),OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,(void*)p.salt.p,(size_t)(p.salt.end-p.salt.p)),OSSL_PARAM_construct_uint64(OSSL_KDF_PARAM_ITER,&p.iterations),OSSL_PARAM_construct_int(OSSL_KDF_PARAM_PKCS5,&pkcs5),OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,"SHA256",0),OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_PROPERTIES,PROP,0),OSSL_PARAM_construct_end()};
 if(!stage("pfx-pbes2-derive\n")||EVP_KDF_derive(kd,keybytes,32,params)<=0||EVP_DecryptInit_ex2(cc,cipher,keybytes,p.iv.p,NULL)<=0||EVP_DecryptUpdate(cc,out,&got,ciphertext.p,(int)size)<=0||got<0||(size_t)got>size||EVP_DecryptFinal_ex(cc,out+got,&tail)<=0||tail<0||(size_t)(got+tail)>size)goto end;*n=(size_t)(got+tail);
 end:OPENSSL_cleanse(keybytes,32);EVP_KDF_CTX_free(kd);EVP_KDF_free(kdf);EVP_CIPHER_CTX_free(cc);EVP_CIPHER_free(cipher);if(!*n){e->error="crypto";OPENSSL_clear_free(out,size+16);out=NULL;}return out;
}
typedef struct {X509*x;unsigned char*der;size_t n;char fp[65];int ca,time,ku_present,sign_bit,enc_bit,eku_present,email_bit,mailbox,sign_ok,decrypt_ok;} Cert;
typedef struct {EVP_PKEY*keys[8];unsigned key_count;Cert certs[32];unsigned cert_count;int key_for_cert[32];} IdentitySet;
static int tree(Engine*e,Der d,unsigned depth){if(depth>16)return 0;while(d.p<d.end){if(++e->nodes>4096)return 0;unsigned tag=*d.p;if((tag&31)==31)return 0;Der v;if(!tlv(&d,(int)tag,&v))return 0;if((tag&32)&&!tree(e,v,depth+1))return 0;}return 1;}
static int canonical_asn1(Engine*e,Der d,const ASN1_ITEM*item){const unsigned char*p=d.p;ASN1_VALUE*v=ASN1_item_d2i_ex(NULL,&p,(long)(d.end-d.p),item,e->ctx,PROP);if(!v||p!=d.end){ASN1_item_free(v,item);return 0;}unsigned char*out=NULL;int n=ASN1_item_i2d(v,&out,item);int ok=n>=0&&(size_t)n==(size_t)(d.end-d.p)&&!CRYPTO_memcmp(out,d.p,(size_t)n);OPENSSL_clear_free(out,n>0?(size_t)n:0);ASN1_item_free(v,item);return ok;}
static int attrs(Der*d){if(d->p==d->end)return 1;Der set;if(!tlv(d,0x31,&set)||d->p!=d->end)return 0;unsigned count=0;int friendly=0,local=0;while(set.p<set.end){Der a,o,values;if(++count>8||!tlv(&set,0x30,&a)||!tlv(&a,6,&o)||!tlv(&a,0x31,&values)||a.p!=a.end||values.p==values.end)return 0;static const unsigned char f[]={0x2a,0x86,0x48,0x86,0xf7,0x0d,1,9,20},l[]={0x2a,0x86,0x48,0x86,0xf7,0x0d,1,9,21};if(eq(&o,f,sizeof f)){Der text;if(friendly++||!tlv(&values,0x1e,&text)||values.p!=values.end||text.end-text.p>512||(text.end-text.p)%2)return 0;}else if(eq(&o,l,sizeof l)){Der id;if(local++||!tlv(&values,4,&id)||values.p!=values.end||id.end-id.p>64)return 0;}}
 return 1;}
static int add_key(Engine*e,IdentitySet*s,Der raw){if(s->key_count>=8||raw.end-raw.p>65536){e->error="limit";return 0;}if(!canonical_asn1(e,raw,ASN1_ITEM_rptr(PKCS8_PRIV_KEY_INFO)))return 0;const unsigned char*p=raw.p;PKCS8_PRIV_KEY_INFO*info=(PKCS8_PRIV_KEY_INFO*)ASN1_item_d2i_ex(NULL,&p,(long)(raw.end-raw.p),ASN1_ITEM_rptr(PKCS8_PRIV_KEY_INFO),e->ctx,PROP);if(!info||p!=raw.end){PKCS8_PRIV_KEY_INFO_free(info);return 0;}EVP_PKEY*k=EVP_PKCS82PKEY_ex(info,e->ctx,PROP);PKCS8_PRIV_KEY_INFO_free(info);if(!k||!provider_ok(EVP_PKEY_get0_provider(k),e)||!EVP_PKEY_is_a(k,"RSA")||EVP_PKEY_get_bits(k)<2048||EVP_PKEY_get_bits(k)>8192){EVP_PKEY_free(k);return 0;}EVP_PKEY_CTX*pc=EVP_PKEY_CTX_new_from_pkey(e->ctx,k,PROP);int ok=pc&&EVP_PKEY_private_check(pc)==1&&EVP_PKEY_pairwise_check(pc)==1;EVP_PKEY_CTX_free(pc);if(!ok){EVP_PKEY_free(k);return 0;}s->keys[s->key_count++]=k;return stage("pfx-key-decoded\n");}
static int add_cert(Engine*e,IdentitySet*s,Der raw,Job*q){if(raw.end-raw.p>65536||++e->certbags>32)return 0;char fp[65];if(!digest(e->ctx,raw.p,(size_t)(raw.end-raw.p),fp))return 0;for(unsigned i=0;i<s->cert_count;i++)if(!strcmp(s->certs[i].fp,fp))return s->certs[i].n==(size_t)(raw.end-raw.p)&&!CRYPTO_memcmp(s->certs[i].der,raw.p,s->certs[i].n);
 X509*x=X509_new_ex(e->ctx,PROP);const unsigned char*p=raw.p;if(!x||!d2i_X509(&x,&p,(long)(raw.end-raw.p))||p!=raw.end){X509_free(x);return 0;}EVP_PKEY*publickey=X509_get_pubkey(x);if(!publickey||!provider_ok(EVP_PKEY_get0_provider(publickey),e)){EVP_PKEY_free(publickey);X509_free(x);return 0;}EVP_PKEY_free(publickey);unsigned char*again=NULL;int n=i2d_X509(x,&again);int equal=n>0&&(size_t)n==(size_t)(raw.end-raw.p)&&!CRYPTO_memcmp(again,raw.p,(size_t)n);OPENSSL_free(again);if(!equal){X509_free(x);return 0;}
 Cert*c=&s->certs[s->cert_count];c->x=x;c->n=(size_t)(raw.end-raw.p);c->der=OPENSSL_memdup(raw.p,c->n);if(!c->der){X509_free(x);c->x=NULL;return 0;}strcpy(c->fp,fp);s->key_for_cert[s->cert_count]=-1;s->cert_count++;c->ca=X509_check_ca(x)>0;int before=X509_cmp_current_time(X509_get0_notBefore(x)),after=X509_cmp_current_time(X509_get0_notAfter(x));if(!before||!after)return 0;c->time=before>0?1:after<0?2:0;
 for(int i=0;i<X509_get_ext_count(x);i++){
  X509_EXTENSION*ext=X509_get_ext(x,i);ASN1_OBJECT*obj=X509_EXTENSION_get_object(ext);
  for(int j=0;j<i;j++)if(OBJ_cmp(obj,X509_EXTENSION_get_object(X509_get_ext(x,j)))==0)return 0;
  int nid=OBJ_obj2nid(obj);const ASN1_ITEM*item=NULL;
  if(nid==NID_key_usage)item=ASN1_ITEM_rptr(ASN1_BIT_STRING);
  else if(nid==NID_ext_key_usage)item=ASN1_ITEM_rptr(EXTENDED_KEY_USAGE);
  else if(nid==NID_subject_alt_name)item=ASN1_ITEM_rptr(GENERAL_NAMES);
  else if(nid==NID_basic_constraints)item=ASN1_ITEM_rptr(BASIC_CONSTRAINTS);
  if(item){ASN1_OCTET_STRING*bytes=X509_EXTENSION_get_data(ext);int size=ASN1_STRING_length(bytes);const unsigned char*data=ASN1_STRING_get0_data(bytes);if(size<=0||!canonical_asn1(e,(Der){data,data+size},item))return 0;}
 }
 int critical=0;ASN1_BIT_STRING*ku=X509_get_ext_d2i(x,NID_key_usage,&critical,NULL);if(critical==-2||(!ku&&X509_get_ext_by_NID(x,NID_key_usage,-1)>=0)){ASN1_BIT_STRING_free(ku);return 0;}c->ku_present=ku!=NULL;c->sign_bit=ku?ASN1_BIT_STRING_get_bit(ku,0):0;c->enc_bit=ku?ASN1_BIT_STRING_get_bit(ku,2):0;ASN1_BIT_STRING_free(ku);
 critical=0;EXTENDED_KEY_USAGE*eku=X509_get_ext_d2i(x,NID_ext_key_usage,&critical,NULL);if(critical==-2||(!eku&&X509_get_ext_by_NID(x,NID_ext_key_usage,-1)>=0)){EXTENDED_KEY_USAGE_free(eku);return 0;}c->eku_present=eku!=NULL;for(int i=0;eku&&i<sk_ASN1_OBJECT_num(eku);i++)if(OBJ_obj2nid(sk_ASN1_OBJECT_value(eku,i))==NID_email_protect)c->email_bit=1;EXTENDED_KEY_USAGE_free(eku);
 critical=0;GENERAL_NAMES*san=X509_get_ext_d2i(x,NID_subject_alt_name,&critical,NULL);if(critical==-2||(!san&&X509_get_ext_by_NID(x,NID_subject_alt_name,-1)>=0)){GENERAL_NAMES_free(san);return 0;}for(int i=0;san&&i<sk_GENERAL_NAME_num(san);i++){GENERAL_NAME*g=sk_GENERAL_NAME_value(san,i);if(g->type==GEN_EMAIL&&memchr(ASN1_STRING_get0_data(g->d.rfc822Name),0,(size_t)ASN1_STRING_length(g->d.rfc822Name))){GENERAL_NAMES_free(san);return 0;}}GENERAL_NAMES_free(san);
 X509_NAME*subject=X509_get_subject_name(x);int email_index=-1;while((email_index=X509_NAME_get_index_by_NID(subject,NID_pkcs9_emailAddress,email_index))>=0){ASN1_STRING*name=X509_NAME_ENTRY_get_data(X509_NAME_get_entry(subject,email_index));if(ASN1_STRING_length(name)<0||memchr(ASN1_STRING_get0_data(name),0,(size_t)ASN1_STRING_length(name)))return 0;}
 int match=X509_check_email(x,q->mailbox,strlen(q->mailbox),0);if(match<0)return 0;c->mailbox=match==1;int purpose_sign=X509_check_purpose(x,X509_PURPOSE_SMIME_SIGN,0)==1,purpose_enc=X509_check_purpose(x,X509_PURPOSE_SMIME_ENCRYPT,0)==1;
 c->sign_ok=c->mailbox&&!c->ca&&c->time==0&&(!c->ku_present||c->sign_bit)&&(!c->eku_present||c->email_bit)&&purpose_sign;c->decrypt_ok=c->mailbox&&!c->ca&&c->time!=1&&(!c->ku_present||c->enc_bit)&&(!c->eku_present||c->email_bit)&&purpose_enc;for(int i=0;i<X509_get_ext_count(x);i++){X509_EXTENSION*ext=X509_get_ext(x,i);if(X509_EXTENSION_get_critical(ext)&&!X509_supported_extension(ext)){c->sign_ok=0;c->decrypt_ok=0;}}return 1;}
static int parse_bags(Engine*e,IdentitySet*s,Der raw,unsigned depth,int encrypted,Segment*password,Job*q){if(depth>4||!tree(e,raw,0)||!canonical_asn1(e,raw,ASN1_ITEM_rptr(PKCS12_SAFEBAGS)))return 0;Der sequence;if(!tlv(&raw,0x30,&sequence)||raw.p!=raw.end)return 0;while(sequence.p<sequence.end){if(++e->bags>64)return 0;Der bag,id,value;if(!tlv(&sequence,0x30,&bag)||!tlv(&bag,6,&id)||!tlv(&bag,0xa0,&value)||!attrs(&bag))return 0;static const unsigned char prefix[]={0x2a,0x86,0x48,0x86,0xf7,0x0d,1,12,10,1};if(id.end-id.p!=11||memcmp(id.p,prefix,10))return 0;unsigned type=id.p[10];if(type==6){if(!parse_bags(e,s,value,depth+1,encrypted,password,q))return 0;}
 else if(type==3){Der cb,certbytes;if(!tlv(&value,0x30,&cb)||value.p!=value.end||!oid(&cb,"2a864886f70d01091601"))return 0;Der explicit;if(!tlv(&cb,0xa0,&explicit)||cb.p!=cb.end||!tlv(&explicit,4,&certbytes)||explicit.p!=explicit.end||!add_cert(e,s,certbytes,q))return 0;}
 else if(type==1||type==2){if(++e->keybags>8)return 0;if(type==1){if(!encrypted||!add_key(e,s,value))return 0;}else{Der wrapped,algorithm,ciphertext;const unsigned char*algstart;if(!tlv(&value,0x30,&wrapped)||value.p!=value.end)return 0;algstart=wrapped.p;if(!tlv(&wrapped,0x30,&algorithm))return 0;algorithm.p=algstart;algorithm.end=wrapped.p;if(!tlv(&wrapped,4,&ciphertext)||wrapped.p!=wrapped.end)return 0;size_t n=0;unsigned char*plain=decrypt_pbe(e,algorithm,ciphertext,password,&n);if(!plain)return 0;Der keyder={plain,plain+n};int ok=add_key(e,s,keyder);OPENSSL_clear_free(plain,(size_t)(ciphertext.end-ciphertext.p)+16);if(!ok)return 0;}}
 else return 0;
 }return 1;}
static int load_pfx(Engine*e,IdentitySet*s,Job*q){Der all={q->seg[0].p,q->seg[0].p+q->seg[0].n},outer,authinfo,ex,auth,mac;uint64_t version;if(!tree(e,all,0)||!tlv(&all,0x30,&outer)||all.p!=all.end||!der_uint(&outer,&version)||version!=3||!tlv(&outer,0x30,&authinfo)||!oid(&authinfo,"2a864886f70d010701")||!tlv(&authinfo,0xa0,&ex)||authinfo.p!=authinfo.end||!tlv(&ex,4,&auth)||ex.p!=ex.end||!tlv(&outer,0x30,&mac)||outer.p!=outer.end)return -1;
 int verified=pfx_mac(e,auth,mac,&q->seg[1]);if(verified!=1)return verified==0?0:-1;Der list;if(!tlv(&auth,0x30,&list)||auth.p!=auth.end)return -1;while(list.p<list.end){if(++e->safes>8)return -1;Der ci,id,content;if(!tlv(&list,0x30,&ci)||!tlv(&ci,6,&id)||!tlv(&ci,0xa0,&content)||ci.p!=ci.end)return -1;static const unsigned char data[]={0x2a,0x86,0x48,0x86,0xf7,0x0d,1,7,1},enc[]={0x2a,0x86,0x48,0x86,0xf7,0x0d,1,7,6};if(eq(&id,data,sizeof data)){Der bags;if(!tlv(&content,4,&bags)||content.p!=content.end||!parse_bags(e,s,bags,0,0,&q->seg[1],q))return -1;}
 else if(eq(&id,enc,sizeof enc)){Der ed,eci,alg,ciphertext;uint64_t v;const unsigned char*start;if(!tlv(&content,0x30,&ed)||content.p!=content.end||!der_uint(&ed,&v)||v!=0||!tlv(&ed,0x30,&eci)||ed.p!=ed.end||!oid(&eci,"2a864886f70d010701"))return -1;start=eci.p;if(!tlv(&eci,0x30,&alg))return -1;alg.p=start;alg.end=eci.p;if(!tlv(&eci,0x80,&ciphertext)||eci.p!=eci.end)return -1;size_t n=0;unsigned char*plain=decrypt_pbe(e,alg,ciphertext,&q->seg[1],&n);if(!plain)return -1;Der bags={plain,plain+n};int ok=parse_bags(e,s,bags,0,1,&q->seg[1],q);OPENSSL_clear_free(plain,(size_t)(ciphertext.end-ciphertext.p)+16);if(!ok)return -1;}
 else return -1;
 }return s->key_count&&s->cert_count?1:-1;}
static int proof(Engine*e,EVP_PKEY*k,Cert*c,Job*q){unsigned char random[32],sig[1024];size_t n=sizeof sig;char challenge[1024];EVP_MD_CTX*sign=EVP_MD_CTX_new(),*verify=EVP_MD_CTX_new();EVP_PKEY*pub=X509_get_pubkey(c->x);int ok=0;if(!sign||!verify||!pub||!provider_ok(EVP_PKEY_get0_provider(pub),e)||RAND_bytes_ex(e->ctx,random,sizeof random,0)<=0)goto end;char nonce[65];tohex(random,32,nonce);int length=snprintf(challenge,sizeof challenge,"PFX2-possession%c%s%c%s%c%s%c%s",0,q->id,0,q->pfxdigest,0,c->fp,0,nonce);if(length<0||(size_t)length>=sizeof challenge)goto end;if(EVP_DigestSignInit_ex(sign,NULL,"SHA256",e->ctx,PROP,k,NULL)<=0||EVP_DigestSignUpdate(sign,challenge,(size_t)length)<=0||EVP_DigestSignFinal(sign,sig,&n)<=0||n>sizeof sig||EVP_DigestVerifyInit_ex(verify,NULL,"SHA256",e->ctx,PROP,pub,NULL)<=0||EVP_DigestVerifyUpdate(verify,challenge,(size_t)length)<=0||EVP_DigestVerifyFinal(verify,sig,n)!=1)goto end;ok=stage("pfx-possession-ok\n");
 end:EVP_MD_CTX_free(sign);EVP_MD_CTX_free(verify);EVP_PKEY_free(pub);OPENSSL_cleanse(sig,sizeof sig);OPENSSL_cleanse(random,sizeof random);OPENSSL_cleanse(challenge,sizeof challenge);return ok;}
static int associate(Engine*e,IdentitySet*s,Job*q){for(unsigned k=0;k<s->key_count;k++){int matched=0;for(unsigned c=0;c<s->cert_count;c++){if(X509_check_private_key(s->certs[c].x,s->keys[k])!=1){ERR_clear_error();continue;}matched=1;if(s->key_for_cert[c]>=0){if(EVP_PKEY_eq(s->keys[s->key_for_cert[c]],s->keys[k])!=1)return 0;}else{if(!proof(e,s->keys[k],&s->certs[c],q))return 0;s->key_for_cert[c]=(int)k;}}if(!matched)return 0;}return 1;}
static void free_set(IdentitySet*s){for(unsigned i=0;i<s->key_count;i++)EVP_PKEY_free(s->keys[i]);for(unsigned i=0;i<s->cert_count;i++){X509_free(s->certs[i].x);OPENSSL_free(s->certs[i].der);}}
static int append(char*b,size_t cap,size_t*n,const char*format,...){va_list a;va_start(a,format);int added=vsnprintf(b+*n,cap-*n,format,a);va_end(a);if(added<0||(size_t)added>=cap-*n)return 0;*n+=(size_t)added;return 1;}
static const char*boolean(int n){return n?"true":"false";}
static int public_result(IdentitySet*s,Engine*e,Job*q,int chosen,unsigned char**out,size_t*n,char*facts,size_t cap){unsigned order[32],count=0;for(unsigned i=0;i<s->cert_count;i++)if(chosen<0||i==(unsigned)chosen)order[count++]=i;for(unsigned i=0;i<count;i++)for(unsigned j=i+1;j<count;j++)if(strcmp(s->certs[order[i]].fp,s->certs[order[j]].fp)>0){unsigned a=order[i];order[i]=order[j];order[j]=a;}size_t total=0;for(unsigned i=0;i<count;i++)total+=s->certs[order[i]].n;if(total>2u*1024u*1024u)return 0;*out=OPENSSL_malloc(total?total:1);if(!*out)return 0;*n=total;size_t pos=0,f=0;
 if(!append(facts,cap,&f,"{\"macVerified\":true,\"bagCount\":%u,\"keyBagCount\":%u,\"certBagCount\":%u,\"certificates\":[",e->bags,e->keybags,e->certbags))return 0;
 for(unsigned i=0;i<count;i++){Cert*c=&s->certs[order[i]];memcpy(*out+pos,c->der,c->n);if(!append(facts,cap,&f,"%s{\"fingerprint\":\"%s\",\"offset\":%zu,\"length\":%zu}",i?",":"",c->fp,pos,c->n))return 0;pos+=c->n;}if(!append(facts,cap,&f,"],\"identities\":["))return 0;unsigned identities=0;
 for(unsigned i=0;i<count;i++){unsigned idx=order[i];if(s->key_for_cert[idx]<0)continue;Cert*c=&s->certs[idx];if(!append(facts,cap,&f,"%s{\"fingerprint\":\"%s\",\"certIndex\":%u,\"possessionVerified\":true,\"mailboxMatches\":%s,\"ca\":%s,\"timeStatus\":\"%s\",\"ku\":{\"present\":%s,\"digitalSignature\":%s,\"keyEncipherment\":%s},\"eku\":{\"present\":%s,\"emailProtection\":%s},\"signAllowed\":%s,\"decryptAllowed\":%s}",identities++?",":"",c->fp,i,boolean(c->mailbox),boolean(c->ca),c->time==1?"notYetValid":c->time==2?"expired":"current",boolean(c->ku_present),boolean(c->sign_bit),boolean(c->enc_bit),boolean(c->eku_present),boolean(c->email_bit),boolean(c->sign_ok),boolean(c->decrypt_ok)))return 0;}
 return append(facts,cap,&f,"],\"selectedFingerprint\":\"%s\"}",q->selected);
}
static const char*execute(Job*q,Engine*e,unsigned char**out,size_t*n,char*facts,size_t facts_cap){IdentitySet s={0};for(unsigned i=0;i<32;i++)s.key_for_cert[i]=-1;const char*err="protocol";CMS_ContentInfo*cms=NULL;EVP_MD*md=NULL;BIO*input=NULL,*output=NULL;BIO_METHOD*method=NULL;Quarantine quarantine={0};
 int inspect=!strcmp(q->op,"inspect"),select=!strcmp(q->op,"select"),sign=!strcmp(q->op,"sign"),decrypt=!strcmp(q->op,"decrypt"),detached=!strcmp(q->profile,"pfx-rsa-sha256-detached-v2"),opaque=!strcmp(q->profile,"pfx-rsa-sha256-opaque-v2"),bits=!strcmp(q->profile,"pfx-rsa-aes128gcm-v2")?128:!strcmp(q->profile,"pfx-rsa-aes256gcm-v2")?256:0;
 if(!mailbox_ok(q->mailbox)||(inspect?q->selected[0]!=0:!hex64(q->selected))||q->count!=(unsigned)(sign||decrypt?3:2)||strcmp(q->seg[0].role,"pfx")||!q->seg[0].n||q->seg[0].n>PFX_MAX||strcmp(q->seg[1].role,"passwordUtf8")||!utf8_password(q->seg[1].p,q->seg[1].n)||strcmp(q->pfxdigest,q->seg[0].sha))goto end;
 if((!inspect&&!select&&!sign&&!decrypt)||(inspect&&strcmp(q->profile,"pfx-inspect-rsa-v2"))||(select&&strcmp(q->profile,"pfx-select-rsa-v2"))||(sign&&!detached&&!opaque)||(decrypt&&!bits)){err="unsupported";goto end;}
 if(sign&&(strcmp(q->seg[2].role,"content")||q->seg[2].n>CONTENT_MAX))goto end;if(decrypt&&(strcmp(q->seg[2].role,"cmsDer")||!q->seg[2].n||q->seg[2].n>RESULT_MAX))goto end;
 int loaded=load_pfx(e,&s,q);if(loaded!=1){err=loaded==0?"unlock_failed":e->error;goto end;}if(!associate(e,&s,q)){err="identity";goto end;}int chosen=-1;for(unsigned i=0;i<s.cert_count;i++)if(s.key_for_cert[i]>=0&&!strcmp(s.certs[i].fp,q->selected))chosen=(int)i;
 if(inspect){if(!public_result(&s,e,q,-1,out,n,facts,facts_cap)){err="limit";goto end;}err=NULL;goto end;}
 if(chosen<0){err="selection";goto end;}Cert*c=&s.certs[chosen];if(!c->mailbox){err="mailbox";goto end;}EVP_PKEY*k=s.keys[s.key_for_cert[chosen]];
 if(select){if(!c->sign_ok&&!c->decrypt_ok){err="policy";goto end;}if(!public_result(&s,e,q,chosen,out,n,facts,facts_cap)){err="limit";goto end;}err=NULL;goto end;}
 if(sign){if(!c->sign_ok){err="policy";goto end;}input=BIO_new_mem_buf(q->seg[2].p,(int)q->seg[2].n);cms=CMS_sign_ex(NULL,NULL,NULL,NULL,CMS_BINARY|CMS_PARTIAL|(detached?CMS_DETACHED:0),e->ctx,PROP);md=EVP_MD_fetch(e->ctx,"SHA256",PROP);if(!input||!cms||!md||!provider_ok(EVP_MD_get0_provider(md),e)||!CMS_add1_signer(cms,c->x,k,md,CMS_NOSMIMECAP)||!CMS_final(cms,input,NULL,CMS_BINARY|(detached?CMS_DETACHED:0))||!signature_profile(cms,detached)||!serialise(cms,out,n)){err="crypto";goto end;}snprintf(facts,facts_cap,"{\"macVerified\":true,\"selectedFingerprint\":\"%s\",\"possessionVerified\":true,\"mailboxMatches\":true,\"signatureAlgorithm\":\"RSA-SHA256\",\"detached\":%s,\"chainEmbedded\":false}",c->fp,boolean(detached));err=NULL;goto end;}
 if(!c->decrypt_ok){err="policy";goto end;}if(!auth_profile(&q->seg[2],bits)){err="unsupported";goto end;}const unsigned char*p=q->seg[2].p;cms=CMS_ContentInfo_new_ex(e->ctx,PROP);if(!cms||!d2i_CMS_ContentInfo(&cms,&p,(long)q->seg[2].n)||p!=q->seg[2].p+q->seg[2].n){err="protocol";goto end;}unsigned char*again=NULL;int length=i2d_CMS_ContentInfo(cms,&again);int canon=length>0&&(size_t)length==q->seg[2].n&&!CRYPTO_memcmp(again,q->seg[2].p,q->seg[2].n);OPENSSL_free(again);if(!canon){err="protocol";goto end;}STACK_OF(CMS_RecipientInfo)*ris=CMS_get0_RecipientInfos(cms);if(!ris||sk_CMS_RecipientInfo_num(ris)<1||sk_CMS_RecipientInfo_num(ris)>32){err="limit";goto end;}for(int i=0;i<sk_CMS_RecipientInfo_num(ris);i++){CMS_RecipientInfo*ri=sk_CMS_RecipientInfo_value(ris,i);X509_ALGOR*a=NULL;const ASN1_OBJECT*o=NULL;if(CMS_RecipientInfo_type(ri)!=CMS_RECIPINFO_TRANS||!CMS_RecipientInfo_ktri_get0_algs(ri,NULL,NULL,&a)){err="unsupported";goto end;}X509_ALGOR_get0(&o,NULL,NULL,a);if(OBJ_obj2nid(o)!=NID_rsaEncryption){err="unsupported";goto end;}}
 quarantine.p=OPENSSL_malloc(CONTENT_MAX);output=new_quarantine(&quarantine,&method);if(!quarantine.p||!output){err="crypto";goto end;}if(CMS_decrypt(cms,k,c->x,NULL,output,CMS_BINARY)!=1||quarantine.limit){err=quarantine.limit?"limit":"crypto";goto end;}*out=quarantine.p;*n=quarantine.n;quarantine.p=NULL;snprintf(facts,facts_cap,"{\"macVerified\":true,\"selectedFingerprint\":\"%s\",\"possessionVerified\":true,\"mailboxMatches\":true,\"integrity\":\"authenticated\",\"contentType\":\"1.2.840.113549.1.9.16.1.23\",\"cipher\":\"AES-%d-GCM\",\"tagBytes\":16}",c->fp,bits);err=NULL;
 end:if(err&&*out){OPENSSL_clear_free(*out,*n);*out=NULL;*n=0;}BIO_free(input);BIO_free(output);BIO_meth_free(method);OPENSSL_clear_free(quarantine.p,quarantine.p?CONTENT_MAX:0);CMS_ContentInfo_free(cms);EVP_MD_free(md);free_set(&s);ERR_clear_error();return err;
}
static int emit(Job*q,Engine*e,const char*error,unsigned char*payload,size_t n,const char*facts){char meta[META_MAX],sha[65];size_t m=0;if(!append(meta,sizeof meta,&m,"{\"v\":2,\"jobId\":\"%s\",\"operation\":\"%s\",\"profile\":\"%s\",\"mailbox\":\"%s\",\"selectedFingerprint\":\"%s\",\"pfxDigest\":\"%s\",\"inputDigest\":\"%s\",\"state\":\"%s\"",q->id,q->op,q->profile,q->mailbox,q->selected,q->pfxdigest,q->digest,error?"failed":"complete"))return 0;if(error){if(!append(meta,sizeof meta,&m,",\"errorCode\":\"%s\"}",error))return 0;n=0;}else{if(n>RESULT_MAX||!digest(e->ctx,payload,n,sha)||!append(meta,sizeof meta,&m,",\"resultDigest\":\"%s\",\"resultLength\":%zu,\"facts\":%s}",sha,n,facts))return 0;}unsigned char h[12];memcpy(h,"SCM2",4);put32(h+4,(uint32_t)m);put32(h+8,(uint32_t)n);return ioall(4,h,12,1)&&ioall(4,meta,m,1)&&(error||ioall(4,payload,n,1));}
static napi_value run(napi_env env,napi_callback_info info){(void)info;Job q={0};Engine e={0};e.error="unsupported";unsigned char*out=NULL;size_t n=0;char facts[META_MAX]={0};e.ctx=OSSL_LIB_CTX_new();e.provider=e.ctx?OSSL_PROVIDER_load(e.ctx,"default"):NULL;const char*error="crypto";if(e.ctx&&e.provider){if(!read_job(&q)||!bound(e.ctx,&q))error="protocol";else error=execute(&q,&e,&out,&n,facts,sizeof facts);}int ok=emit(&q,&e,error,out,n,facts);OPENSSL_clear_free(out,n);OPENSSL_clear_free(q.payload,q.bytes);OSSL_PROVIDER_unload(e.provider);OPENSSL_thread_stop_ex(e.ctx);OSSL_LIB_CTX_free(e.ctx);ERR_clear_error();close(3);close(4);napi_value result;napi_get_boolean(env,ok&&!error,&result);return result;}
static napi_value init(napi_env env,napi_value exports){napi_value fn;napi_create_function(env,"runJob",NAPI_AUTO_LENGTH,run,NULL,&fn);napi_set_named_property(env,exports,"runJob",fn);return exports;}
NAPI_MODULE(NODE_GYP_MODULE_NAME,init)
