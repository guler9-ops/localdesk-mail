#define NAPI_VERSION 8
#include <node_api.h>
#include <openssl/cms.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <openssl/evp.h>
#include <openssl/x509_vfy.h>
#include <openssl/buffer.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#define CONTENT_MAX (20u*1024u*1024u)
#define PAYLOAD_MAX (24u*1024u*1024u)
#define META_MAX 16384u
#define SEG_MAX 36
/* No JS input or key buffers: the single entry reads fixed private FDs. */
typedef struct {
  char role[24],sha[65];
  size_t n;
  unsigned char *p;
}
Segment;
typedef struct {
  char id[37],op[16],profile[48],digest[65];
  Segment seg[SEG_MAX];
  unsigned count;
  unsigned char *payload;
  size_t bytes;
}
Job;
typedef struct {
  const char *p,*end;
}
Json;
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
static int parse(Job*q,const char*p,size_t n){
  Json j={
    p,p+n
  }
  ;
  size_t v;
  if(!ch(&j,'{')||!key(&j,"v")||!number(&j,&v)||v!=1||!ch(&j,',')||!key(&j,"jobId")||!str(&j,q->id,sizeof q->id)||!uuid(q->id)||!ch(&j,',')||!key(&j,"operation")||!str(&j,q->op,sizeof q->op)||!ch(&j,',')||!key(&j,"profile")||!str(&j,q->profile,sizeof q->profile)||!ch(&j,',')||!key(&j,"segments")||!ch(&j,'['))return 0;
  do {
    if(q->count>=SEG_MAX)return 0;
    Segment*s=&q->seg[q->count++];
    if(!ch(&j,'{')||!key(&j,"role")||!str(&j,s->role,sizeof s->role)||!ch(&j,',')||!key(&j,"length")||!number(&j,&s->n)||(s->n>(!strcmp(s->role,"der")?PAYLOAD_MAX:CONTENT_MAX))||!ch(&j,',')||!key(&j,"sha256")||!str(&j,s->sha,sizeof s->sha)||!hex64(s->sha)||!ch(&j,'}'))return 0;
    ws(&j);
    if(j.p<j.end&&*j.p==','){
      j.p++;
      continue;
    }
    break;
  }
  while(1);
  return ch(&j,']')&&ch(&j,',')&&key(&j,"inputDigest")&&str(&j,q->digest,sizeof q->digest)&&hex64(q->digest)&&ch(&j,'}')&&!ws(&j);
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
  unsigned char d[32];
  size_t l=0;
  if(!EVP_Q_digest(ctx,"SHA256",NULL,p,n,d,&l)||l!=32)return 0;
  tohex(d,32,out);
  return 1;
}
static int binding(OSSL_LIB_CTX*ctx,Job*q){
  char pre[8192];
  int n=snprintf(pre,sizeof pre,"SCM1%c%s%c%s%c%s%c",0,q->op,0,q->profile,0,q->id,0);
  for(unsigned i=0;i<q->count;i++){
    Segment*s=&q->seg[i];
    char actual[65];
    if(!digest(ctx,s->p,s->n,actual)||strcmp(actual,s->sha))return 0;
    int a=snprintf(pre+n,sizeof pre-(size_t)n,"%s%c%zu%c%s\n",s->role,0,s->n,0,s->sha);
    if(a<0||(size_t)a>=sizeof pre-(size_t)n)return 0;
    n+=a;
  }
  char actual[65];
  return digest(ctx,pre,n,actual)&&!strcmp(actual,q->digest);
}
static int readjob(Job*q){
  unsigned char h[12];
  if(!ioall(3,h,12,0)||memcmp(h,"SCM1",4))return 0;
  size_t m=be32(h+4),n=be32(h+8);
  if(!m||m>META_MAX||n>PAYLOAD_MAX)return 0;
  char*metadata=OPENSSL_malloc(m);
  if(!metadata)return 0;
  int ok=ioall(3,metadata,m,0)&&parse(q,metadata,m);
  OPENSSL_clear_free(metadata,m);
  if(!ok)return 0;
  size_t sum=0;
  for(unsigned i=0;i<q->count;i++){
    if(q->seg[i].n>n-sum)return 0;
    sum+=q->seg[i].n;
  }
  if(sum!=n)return 0;
  q->bytes=n;
  q->payload=OPENSSL_malloc(n?n:1);
  if(!q->payload||!ioall(3,q->payload,n,0))return 0;
  size_t pos=0;
  for(unsigned i=0;i<q->count;i++){
    q->seg[i].p=q->payload+pos;
    pos+=q->seg[i].n;
  }
  unsigned char extra;
  ssize_t got;
  do{
    got=read(3,&extra,1);
  }
  while(got<0&&errno==EINTR);
  return got==0;
}
/* Bounded native-only quarantine; no OpenSSL partial plaintext reaches FD4. */
typedef struct {
  unsigned char*p;
  size_t n;
  int limit;
}
Quarantine;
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
static int tailspace(BIO*b){
  char buf[256];
  int n;
  while((n=BIO_read(b,buf,sizeof buf))>0)for(int i=0;i<n;i++)if(buf[i]!=' '&&buf[i]!='\r'&&buf[i]!='\n'&&buf[i]!='\t')return 0;
  return 1;
}
static int nopass(char*b,int size,int rw,void*u){
  (void)b;
  (void)size;
  (void)rw;
  (void)u;
  return 0;
}
static int pemstart(Segment*s,const char*first,const char*second){
  size_t n=0;
  while(n<s->n&&(s->p[n]==32||s->p[n]==9||s->p[n]==10||s->p[n]==13))n++;
  size_t a=strlen(first);
  return (s->n-n>=a&&!memcmp(s->p+n,first,a))||(second&&s->n-n>=strlen(second)&&!memcmp(s->p+n,second,strlen(second)));
}
static X509*cert(OSSL_LIB_CTX*ctx,Segment*s){
  if(!s||!s->n||s->n>65536||!pemstart(s,"-----BEGIN CERTIFICATE-----",NULL))return NULL;
  BIO*b=BIO_new_mem_buf(s->p,(int)s->n);
  X509*x=X509_new_ex(ctx,NULL);
  if(!b||!x||!PEM_read_bio_X509(b,&x,nopass,NULL)||!tailspace(b)){
    X509_free(x);
    x=NULL;
  }
  BIO_free(b);
  return x;
}
static EVP_PKEY*privatekey(OSSL_LIB_CTX*ctx,Segment*s){
  if(!s||!s->n||s->n>65536||!pemstart(s,"-----BEGIN PRIVATE KEY-----","-----BEGIN RSA PRIVATE KEY-----"))return NULL;
  BIO*b=BIO_new_mem_buf(s->p,(int)s->n);
  EVP_PKEY*k=b?PEM_read_bio_PrivateKey_ex(b,NULL,nopass,NULL,ctx,NULL):NULL;
  if(!k||!tailspace(b)||!EVP_PKEY_is_a(k,"RSA")||EVP_PKEY_get_bits(k)<2048){
    EVP_PKEY_free(k);
    k=NULL;
  }
  BIO_free(b);
  return k;
}
static int rsa_cert(X509*x){
  EVP_PKEY*k=x?X509_get0_pubkey(x):NULL;
  return k&&EVP_PKEY_is_a(k,"RSA")&&EVP_PKEY_get_bits(k)>=2048;
}
static int role(Job*q,unsigned i,const char*r){
  return i<q->count&&!strcmp(q->seg[i].role,r);
}
static CMS_ContentInfo*cmsparse(OSSL_LIB_CTX*ctx,Segment*s){
  if(!s||!s->n)return NULL;
  const unsigned char*p=s->p;
  CMS_ContentInfo*c=CMS_ContentInfo_new_ex(ctx,NULL);
  if(!c||!d2i_CMS_ContentInfo(&c,&p,(long)s->n)||p!=s->p+s->n){
    CMS_ContentInfo_free(c);
    return NULL;
  }
  /* BER/noncanonical/trailing DER is not accepted by this profile. */unsigned char*canonical=NULL;
  int n=i2d_CMS_ContentInfo(c,&canonical);
  int ok=n>0&&(size_t)n==s->n&&!CRYPTO_memcmp(canonical,s->p,s->n);
  OPENSSL_free(canonical);
  if(!ok){
    CMS_ContentInfo_free(c);
    return NULL;
  }
  return c;
}
/* Strict DER shell for AuthEnvelopedData; OpenSSL CMS owns crypto. */
typedef struct {
  const unsigned char*p,*end;
}
Der;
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
static int output(Job*q,OSSL_LIB_CTX*ctx,const char*err,const unsigned char*data,size_t n,const char*facts,size_t discarded){
  char h[META_MAX],sha[65];
  if(!err&&!digest(ctx,data,n,sha))return 0;
  int m;
  if(err)m=snprintf(h,sizeof h,"{\"v\":1,\"jobId\":\"%s\",\"operation\":\"%s\",\"profile\":\"%s\",\"inputDigest\":\"%s\",\"state\":\"failed\",\"errorCode\":\"%s\",\"quarantinedBytesDiscarded\":%zu}",uuid(q->id)?q->id:"00000000-0000-0000-0000-000000000000",q->op,q->profile,hex64(q->digest)?q->digest:"",err,discarded);
  else m=snprintf(h,sizeof h,"{\"v\":1,\"jobId\":\"%s\",\"operation\":\"%s\",\"profile\":\"%s\",\"inputDigest\":\"%s\",\"state\":\"complete\",\"resultDigest\":\"%s\",\"resultLength\":%zu,\"facts\":%s}",q->id,q->op,q->profile,q->digest,sha,n,facts);
  if(m<0||(size_t)m>=sizeof h)return 0;
  unsigned char frame[12];
  memcpy(frame,"SCM1",4);
  put32(frame+4,(uint32_t)m);
  put32(frame+8,err?0:(uint32_t)n);
  return ioall(4,frame,12,1)&&ioall(4,h,(size_t)m,1)&&(err||ioall(4,(void*)data,n,1));
}
static const char*process_job(Job*q,OSSL_LIB_CTX*ctx,unsigned char**result,size_t*result_n,char*facts,size_t facts_n,size_t*discarded){
  const char*err="crypto";
  CMS_ContentInfo*c=NULL;
  BIO*input=NULL,*out=NULL;
  BIO_METHOD*method=NULL;
  X509*x=NULL;
  EVP_PKEY*k=NULL;
  EVP_CIPHER*cipher=NULL;
  EVP_MD*md=NULL;
  STACK_OF(X509)*certs=NULL,*signers=NULL;
  X509_STORE*store=NULL;
  Quarantine quarant={
    0
  }
  ;
  int sign=!strcmp(q->op,"sign"),verify=!strcmp(q->op,"verify"),enc=!strcmp(q->op,"encrypt"),dec=!strcmp(q->op,"decrypt");
  int detached=!strcmp(q->profile,"rsa-sha256-detached-v1"),opaque=!strcmp(q->profile,"rsa-sha256-opaque-v1"),bits=!strcmp(q->profile,"rsa-aes128gcm-v1")?128:!strcmp(q->profile,"rsa-aes256gcm-v1")?256:0;
  if((!sign&&!verify&&!enc&&!dec)||((sign||verify)&&!detached&&!opaque)||((enc||dec)&&!bits)){
    err="unsupported";
    goto end;
  }
  if(sign){
    if(q->count<3||q->count>34||!role(q,0,"content")||!role(q,1,"signer")||!role(q,2,"privateKey")){
      err="protocol";
      goto end;
    }
    x=cert(ctx,&q->seg[1]);
    k=privatekey(ctx,&q->seg[2]);
    if(!rsa_cert(x)||!k||X509_check_private_key(x,k)!=1){
      err="identity";
      goto end;
    }
    certs=sk_X509_new_null();
    if(!certs)goto end;
    for(unsigned i=3;i<q->count;i++){
      X509*t;
      if(!role(q,i,"intermediate")||!(t=cert(ctx,&q->seg[i]))){
        err="protocol";
        goto end;
      }
      if(!sk_X509_push(certs,t)){
        X509_free(t);
        goto end;
      }
    }
    input=BIO_new_mem_buf(q->seg[0].p,(int)q->seg[0].n);
    c=CMS_sign_ex(NULL,NULL,certs,NULL,CMS_BINARY|CMS_PARTIAL|(detached?CMS_DETACHED:0),ctx,NULL);
    md=EVP_MD_fetch(ctx,"SHA256",NULL);
    if(!input||!c||!md||!CMS_add1_signer(c,x,k,md,CMS_NOSMIMECAP)||!CMS_final(c,input,NULL,CMS_BINARY|(detached?CMS_DETACHED:0))||!signature_profile(c,detached)||!serialise(c,result,result_n))goto end;
    snprintf(facts,facts_n,"{\"integrity\":\"signed\",\"signatureAlgorithm\":\"RSA-SHA256\",\"detached\":%s}",detached?"true":"false");
    err=NULL;
    goto end;
  }
  if(enc){
    if(q->count<2||!role(q,0,"content")){
      err="protocol";
      goto end;
    }
    certs=sk_X509_new_null();
    if(!certs)goto end;
    for(unsigned i=1;i<q->count;i++){
      X509*t;
      if(!role(q,i,"recipient")||!(t=cert(ctx,&q->seg[i]))){
        err="protocol";
        goto end;
      }
      if(!rsa_cert(t)||!sk_X509_push(certs,t)){
        X509_free(t);
        err="identity";
        goto end;
      }
    }
    if(sk_X509_num(certs)>32){
      err="limit";
      goto end;
    }
    input=BIO_new_mem_buf(q->seg[0].p,(int)q->seg[0].n);
    cipher=EVP_CIPHER_fetch(ctx,bits==128?"AES-128-GCM":"AES-256-GCM",NULL);
    if(!input||!cipher||!(c=CMS_encrypt_ex(certs,input,cipher,CMS_BINARY,ctx,NULL))||!serialise(c,result,result_n))goto end;
    Segment generated={
      0
    }
    ;
    generated.p=*result;
    generated.n=*result_n;
    if(!auth_profile(&generated,bits)){
      err="unsupported";
      goto end;
    }
    snprintf(facts,facts_n,"{\"contentType\":\"1.2.840.113549.1.9.16.1.23\",\"cipher\":\"AES-%d-GCM\",\"tagBytes\":16}",bits);
    err=NULL;
    goto end;
  }
  if(!role(q,0,"der")||!(c=cmsparse(ctx,&q->seg[0]))){
    err="protocol";
    goto end;
  }
  quarant.p=OPENSSL_malloc(CONTENT_MAX);
  if(!quarant.p||!(out=new_quarantine(&quarant,&method)))goto end;
  if(dec){
    if(q->count!=3||!role(q,1,"recipient")||!role(q,2,"privateKey")){
      err="protocol";
      goto end;
    }
    if(!auth_profile(&q->seg[0],bits)){
      err="unsupported";
      goto end;
    }
    STACK_OF(CMS_RecipientInfo)*ris=CMS_get0_RecipientInfos(c);
    int nr=ris?sk_CMS_RecipientInfo_num(ris):0;
    if(nr<1||nr>32){
      err="unsupported";
      goto end;
    }
    for(int i=0;i<nr;i++){
      CMS_RecipientInfo*ri=sk_CMS_RecipientInfo_value(ris,i);
      X509_ALGOR*alg=NULL;
      const ASN1_OBJECT*obj=NULL;
      if(CMS_RecipientInfo_type(ri)!=CMS_RECIPINFO_TRANS||!CMS_RecipientInfo_ktri_get0_algs(ri,NULL,NULL,&alg)){
        err="unsupported";
        goto end;
      }
      X509_ALGOR_get0(&obj,NULL,NULL,alg);
      if(OBJ_obj2nid(obj)!=NID_rsaEncryption){
        err="unsupported";
        goto end;
      }
    }
    x=cert(ctx,&q->seg[1]);
    k=privatekey(ctx,&q->seg[2]);
    if(!rsa_cert(x)||!k||X509_check_private_key(x,k)!=1){
      err="identity";
      goto end;
    }
    if(CMS_decrypt(c,k,x,NULL,out,CMS_BINARY)!=1||quarant.limit){
      err=quarant.limit?"limit":"integrity";
      goto end;
    }
    snprintf(facts,facts_n,"{\"integrity\":\"authenticated\",\"contentType\":\"1.2.840.113549.1.9.16.1.23\",\"cipher\":\"AES-%d-GCM\",\"tagBytes\":16}",bits);
  }
  if(verify){
    STACK_OF(X509)*embedded=CMS_get1_certs(c);
    int embedded_count=embedded?sk_X509_num(embedded):0;
    sk_X509_pop_free(embedded,X509_free);
    if(embedded_count>32){
      err="limit";
      goto end;
    }
    if(!signature_profile(c,detached)){
      err="unsupported";
      goto end;
    }
    unsigned start=1;
    if(detached){
      if(!role(q,1,"detachedContent")){
        err="protocol";
        goto end;
      }
      input=BIO_new_mem_buf(q->seg[1].p,(int)q->seg[1].n);
      if(!input)goto end;
      start=2;
    }
    if(q->count-start+(unsigned)embedded_count>32){
      err="limit";
      goto end;
    }
    certs=sk_X509_new_null();
    if(!certs)goto end;
    store=X509_STORE_new();
    if(!store)goto end;
    unsigned anchors=0;
    int saw_anchor=0;
    for(unsigned i=start;i<q->count;i++){
      X509*t=cert(ctx,&q->seg[i]);
      if(!t){
        err="protocol";
        goto end;
      }
      if(role(q,i,"intermediate")&&!saw_anchor){
        if(!sk_X509_push(certs,t)){
          X509_free(t);
          goto end;
        }
      }
      else if(role(q,i,"anchor")){
        saw_anchor=1;
        anchors++;
        int added=X509_STORE_add_cert(store,t);
        X509_free(t);
        if(!added){
          err="protocol";
          goto end;
        }
      }
      else{
        X509_free(t);
        err="protocol";
        goto end;
      }
    }
    if(CMS_verify(c,certs,NULL,input,out,CMS_BINARY|CMS_NO_SIGNER_CERT_VERIFY)!=1||quarant.limit){
      err=quarant.limit?"limit":"integrity";
      goto end;
    }
    signers=CMS_get0_signers(c);
    if(!signers||sk_X509_num(signers)!=1||!rsa_cert(sk_X509_value(signers,0))){
      err="unsupported";
      goto end;
    }
    const char*chain="unconfigured";
    if(anchors){
      /* Repeat actual CMS chain+integrity verification with explicit roots only; no network/system roots. */BIO*again=BIO_new(BIO_s_null());
      if(!again)goto end;
      if(input)BIO_reset(input);
      chain=CMS_verify(c,certs,store,input,again,CMS_BINARY)==1?"valid":"invalid";
      BIO_free(again);
      ERR_clear_error();
    }
    unsigned char fp[32];
    unsigned fpn=0;
    char hex[65];
    md=EVP_MD_fetch(ctx,"SHA256",NULL);
    if(!md||!X509_digest(sk_X509_value(signers,0),md,fp,&fpn)||fpn!=32)goto end;
    tohex(fp,32,hex);
    snprintf(facts,facts_n,"{\"integrity\":\"verified\",\"chain\":\"%s\",\"signatureAlgorithm\":\"RSA-SHA256\",\"signerFingerprints\":[\"%s\"],\"revocation\":\"not-evaluated\"}",chain,hex);
  }
  *result=quarant.p;
  *result_n=quarant.n;
  quarant.p=NULL;
  err=NULL;
  end:if(err)*discarded=quarant.n;
  if(err&&*result){
    OPENSSL_clear_free(*result,*result_n);
    *result=NULL;
    *result_n=0;
  }
  BIO_free(input);
  BIO_free(out);
  BIO_meth_free(method);
  OPENSSL_clear_free(quarant.p,quarant.p?CONTENT_MAX:0);
  CMS_ContentInfo_free(c);
  EVP_PKEY_free(k);
  X509_free(x);
  EVP_CIPHER_free(cipher);
  EVP_MD_free(md);
  sk_X509_pop_free(certs,X509_free);
  sk_X509_free(signers);
  X509_STORE_free(store);
  ERR_clear_error();
  return err;
}
static napi_value run(napi_env env,napi_callback_info info){
  (void)info;
  Job q={
    0
  }
  ;
  unsigned char*result=NULL;
  size_t n=0,discarded=0;
  char facts[2048]="{}";
  OSSL_LIB_CTX*ctx=OSSL_LIB_CTX_new();
  OSSL_PROVIDER*provider=ctx?OSSL_PROVIDER_load(ctx,"default"):NULL;
  const char*err="crypto";
  if(ctx&&provider){
    if(!readjob(&q))err="protocol";
    else if(!binding(ctx,&q))err="protocol";
    else {
      static const char stage[]="cms-crypto-start\n";
      if(!ioall(2,(void*)stage,sizeof(stage)-1,1))err="io";
      else err=process_job(&q,ctx,&result,&n,facts,sizeof facts,&discarded);
    }
  }
  int written=output(&q,ctx,err,result,n,facts,discarded);
  OPENSSL_clear_free(result,n);
  OPENSSL_clear_free(q.payload,q.bytes);
  OSSL_PROVIDER_unload(provider);
  OPENSSL_thread_stop_ex(ctx);
  OSSL_LIB_CTX_free(ctx);
  ERR_clear_error();
  close(3);
  close(4);
  napi_value value;
  napi_get_boolean(env,written&&!err,&value);
  return value;
}
static napi_value init(napi_env env,napi_value exports){
  napi_value fn;
  napi_create_function(env,"runJob",NAPI_AUTO_LENGTH,run,NULL,&fn);
  napi_set_named_property(env,exports,"runJob",fn);
  return exports;
}
NAPI_MODULE(NODE_GYP_MODULE_NAME,init)
