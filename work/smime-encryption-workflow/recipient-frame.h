/* Bounded RCP1 framing/hash utilities derived from frozen SCM1; no crypto operations or private-key parsing. */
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
  int n=snprintf(pre,sizeof pre,"RCP1%c%s%c%s%c%s%c",0,q->op,0,q->profile,0,q->id,0);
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
  if(!ioall(3,h,12,0)||memcmp(h,"RCP1",4))return 0;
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
