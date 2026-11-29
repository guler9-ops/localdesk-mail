export const contactPhotoLimits={input:2*1024*1024,pixels:8_000_000,edge:4096,output:24*1024,total:512*1024,size:128};
export function contactPhotoDimensions(input){
 const b=input instanceof Uint8Array?input:new Uint8Array(input),fail=()=>{throw new Error('Wählen Sie eine eindeutige PNG- oder JPEG-Datei bis 2 MB (höchstens 4096 Pixel je Seite und 8 Megapixel).')};
 if(!b.length||b.length>contactPhotoLimits.input)fail();
 let width=0,height=0,mime='',metadata=false;const metadataRanges=[];let segments=0;
 const u32=i=>((b[i]*0x1000000)+(b[i+1]<<16)+(b[i+2]<<8)+b[i+3])>>>0;
 if(b.length>=33&&[137,80,78,71,13,10,26,10].every((v,i)=>b[i]===v)){
  mime='image/png';let p=8,header=false,data=false,end=false;
  while(p<b.length){
   if(++segments>4096)fail();
   if(p+12>b.length)fail();const n=u32(p),type=String.fromCharCode(...b.slice(p+4,p+8));
   if(n>b.length-p-12||!/^[A-Za-z]{4}$/.test(type))fail();
   if(!header&&type!=='IHDR')fail();
   if(type==='IHDR'){
    if(header||p!==8||n!==13||b[p+16]!==8||![0,2,3,4,6].includes(b[p+17])||b[p+18]!==0||b[p+19]!==0||b[p+20]>1)fail();
    header=true;width=u32(p+8);height=u32(p+12);
   }
   if(type==='acTL'||type==='fcTL'||type==='fdAT')fail();
   if(type==='IDAT')data=true;
   p+=12+n;
   if(type==='IEND'){if(n||p!==b.length||!data)fail();end=true;break}
  }
  if(!header||!end)fail();
 }else if(b.length>4&&b[0]===255&&b[1]===216){
  mime='image/jpeg';let p=2,frame=false,end=false,scan=false;
  while(p<b.length){
   if(++segments>4096)fail();
   const markerStart=p;
   if(b[p++]!==255)fail();while(b[p]===255)p++;if(p>=b.length)fail();const marker=b[p++];
   if(marker===217){if(p!==b.length||!frame||!scan)fail();end=true;break}
   if(![192,194,196,219,221,218,254].includes(marker)&&!(marker>=224&&marker<=239))fail();
   if(p+2>b.length)fail();const n=(b[p]<<8)|b[p+1];if(n<2||p+n>b.length)fail();
   if(marker===192||marker===194){
    if(frame||n<8||b[p+2]!==8||![1,3,4].includes(b[p+7])||n!==8+3*b[p+7])fail();frame=true;height=(b[p+3]<<8)|b[p+4];width=(b[p+5]<<8)|b[p+6];
   }
   if(marker>=225&&marker<=239||marker===254){metadata=true;metadataRanges.push([markerStart,p+n])}
   p+=n;
   if(marker===218){
    scan=true;
    if(!frame)fail();let found=false;
    while(p<b.length){
     if(b[p]!==255){p++;continue}
     let q=p+1;while(b[q]===255)q++;if(q>=b.length)fail();
     if(b[q]===0||b[q]>=208&&b[q]<=215){p=q+1;continue}
     found=true;break;
    }
    if(!found)fail();
   }
  }
  if(!end)fail();
 }else fail();
 if(!width||!height||width>contactPhotoLimits.edge||height>contactPhotoLimits.edge||width*height>contactPhotoLimits.pixels)fail();
 return {width,height,mime,metadata,metadataRanges};
}
