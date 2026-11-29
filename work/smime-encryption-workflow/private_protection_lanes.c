#include <node_api.h>
#include <sys/stat.h>
#include <fcntl.h>
static napi_value flags(napi_env env,napi_callback_info info){
 (void)info;napi_value result;napi_create_object(env,&result);
 const char *names[]={"niaInput","niaOutput","storageInput","storageOutput","signingInput","signingOutput","protectionInput","protectionOutput"};
 for(int i=0;i<8;i++){int value=fcntl(5+i,F_GETFD);if(value<0){napi_throw_error(env,0,"Private descriptors unavailable");return 0;}napi_value flag;napi_create_int32(env,value,&flag);napi_set_named_property(env,result,names[i],flag);}
 return result;
}
static napi_value seal(napi_env env,napi_callback_info info){
 struct stat rows[8];int values[8];
 for(int i=0;i<8;i++){
  values[i]=fcntl(5+i,F_GETFD);
  if(values[i]<0||fstat(5+i,&rows[i])||!S_ISFIFO(rows[i].st_mode)||(fcntl(5+i,F_GETFL)&O_ACCMODE)!=(i%2?O_WRONLY:O_RDONLY)){napi_throw_error(env,0,"Eight directional private pipes required");return 0;}
  for(int j=0;j<i;j++)if(rows[i].st_dev==rows[j].st_dev&&rows[i].st_ino==rows[j].st_ino){napi_throw_error(env,0,"Private pipes alias");return 0;}
 }
 for(int i=0;i<8;i++)if(fcntl(5+i,F_SETFD,values[i]|FD_CLOEXEC)||(fcntl(5+i,F_GETFD)&FD_CLOEXEC)==0){napi_throw_error(env,0,"Private pipe seal failed");return 0;}
 return flags(env,info);
}
static napi_value init(napi_env env,napi_value exports){napi_value a,b;napi_create_function(env,"seal",NAPI_AUTO_LENGTH,seal,0,&a);napi_create_function(env,"flags",NAPI_AUTO_LENGTH,flags,0,&b);napi_set_named_property(env,exports,"seal",a);napi_set_named_property(env,exports,"flags",b);return exports;}
NAPI_MODULE(NODE_GYP_MODULE_NAME,init)
