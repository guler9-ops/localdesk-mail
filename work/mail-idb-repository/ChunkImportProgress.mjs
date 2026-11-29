const esc=v=>String(v).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
export function renderChunkImportProgress(value,{language='de'}={}){
 if(!value||value.version!==2||!['receiving','paused','active'].includes(value.state)||!Number.isSafeInteger(value.importedCount)||!Number.isSafeInteger(value.expectedCount)||value.importedCount<0||value.expectedCount<value.importedCount)throw new Error('Invalid import progress');
 const en=language==='en',label=en?'Legacy email import':'Import bisheriger E-Mails',status=value.state==='active'?(en?'Complete':'Abgeschlossen'):value.state==='paused'?(en?'Paused; progress saved':'Unterbrochen; Fortschritt gespeichert'):(en?'Importing':'Wird importiert');
 return '<section data-chunk-import="'+esc(value.id)+'" aria-label="'+label+'"><p role="status">'+status+' · '+value.importedCount+' / '+value.expectedCount+'</p><progress max="'+Math.max(1,value.expectedCount)+'" value="'+(value.expectedCount?value.importedCount:value.state==='active'?1:0)+'" aria-label="'+label+'"></progress></section>';
}
