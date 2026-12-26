
const el = id => document.getElementById(id);
function tag(name,text,style=''){
  const node=document.createElement(name);
  node.textContent=text;
  node.className=style;
  return node;
}
function sample(){
  const rows=[];
  for(const [host,user,ip,n,hour] of [
    ['web-01','deploy','192.0.2.18',7,14],['db-02','alex','198.51.100.8',5,12],
    ['web-01','anna','192.0.2.44',2,11],['lab-03','test','203.0.113.9',6,9]]){
    for(let i=0;i<=n;i++){
      const time=new Date(Date.UTC(2026,1,16,hour,24,i*13)).toISOString().replace('.000','');
      rows.push({host,user,ip,time,result:i===n?'accepted':'failed'});
    }
  }
  return rows;
}
let current;
function show(rows,label){
  const {events,alerts}=correlate(rows);
  current=events.map(({ms,...event})=>event);
  el('error').textContent='';
  el('source').textContent=label;
  el('total').textContent=events.length;
  el('hosts').textContent=new Set(events.map(e=>e.host)).size;
  el('hits').textContent=alerts.length;
  charts(events);
  const list=el('list');
  list.replaceChildren();
  el('who').textContent='';
  el('timeline').replaceChildren();
  if(!alerts.length)list.textContent='Совпадений с правилом нет';
  for(const alert of alerts.slice(0,100)){
    const button=tag('button','');
    const line=tag('div','','row');
    line.append(tag('code',alert.ip),tag('span',alert.failures.length+' отказов','fail'));
    button.append(tag('code',alert.user+'@'+alert.host),line,tag('div',alert.time.replace('T',' '),'row'));
    button.onclick=()=>{
      for(const item of list.children)item.setAttribute('aria-pressed',String(item===button));
      el('who').textContent=alert.user+'@'+alert.host+' · '+alert.ip;
      el('timeline').replaceChildren(...[...alert.failures,alert].map(e=>{
        const li=tag('li','');
        li.append(tag('time',e.time.slice(5,19).replace('T',' ')),e===alert?tag('em','Успешный вход'):tag('span','Отказ','fail'));
        return li;
      }));
    };
    list.append(button);
  }
  list.firstElementChild?.click();
  if(alerts.length>100)list.append(tag('p','Показаны 100 последних срабатываний'));
}
function charts(events){
  const first=events[0]?.ms??0, last=events.at(-1)?.ms??0;
  const step=Math.max(1000,Math.ceil((last-first+1)/24000)*1000);
  const bins=Array.from({length:Math.min(24,Math.floor((last-first)/step)+1)},()=>({failed:0,accepted:0}));
  const hosts=new Map();
  let fails=0;
  for(const event of events){
    bins[Math.floor((event.ms-first)/step)][event.result]++;
    if(event.result==='failed'){
      fails++;
      hosts.set(event.host,(hosts.get(event.host)||0)+1);
    }
  }
  el('failed').textContent='● Отказы '+fails;
  el('accepted').textContent='● Успешные '+(events.length-fails);
  const max=Math.max(1,...bins.map(b=>b.failed+b.accepted));
  const stamp=ms=>new Date(ms).toISOString().slice(5,19).replace('T',' ');
  el('bars').replaceChildren(...bins.map((b,i)=>{
    const bar=tag('div','','bin');
    bar.title=stamp(first+i*step)+' UTC · отказов '+b.failed+' · успешно '+b.accepted;
    bar.setAttribute('aria-label',bar.title);
    for(const result of ['failed','accepted']){
      const segment=tag('div','',result==='failed'?'bad':'good');
      segment.style.height=(100*b[result]/max)+'%';
      bar.append(segment);
    }
    return bar;
  }));
  el('axis').replaceChildren(tag('code',events.length?stamp(first):''),tag('code',events.length?stamp(last):''));
  const top=[...hosts].sort((a,b)=>b[1]-a[1]).slice(0,5);
  el('ranking').textContent=top.length?'':'Нет отказов';
  for(const [name,count] of top){
    const row=tag('div','','row'), line=tag('div','','bad');
    row.append(tag('code',name),tag('code',count));
    line.style.width=(100*count/top[0][1])+'%';
    el('ranking').append(row,line);
  }
}

const online=location.protocol==='http:' && location.hostname==='127.0.0.1';
const historyBox=el('history');
async function api(path,body){
  const res=await fetch('/api/'+path,body?{method:'POST',headers:{'Content-Type':'application/json','X-Tinker':'1'},body:JSON.stringify(body)}:{});
  const data=await res.json();
  if(!res.ok)throw Error(data.error||'Ошибка сервера');
  return data;
}
async function busy(task){
  const controls=document.querySelectorAll('button,select,input');
  controls.forEach(c=>c.disabled=true);
  el('error').textContent='';
  try{await task();}
  catch(e){el('error').textContent=e instanceof SyntaxError?'Ошибка JSON':e.message;}
  finally{controls.forEach(c=>c.disabled=false);}
}
function demo(){
  historyBox.value='';
  show(sample(),'ДЕМО / 16 ФЕВРАЛЯ 2026');
}
async function selectBatch(){
  if(!historyBox.value)return demo();
  const choice=historyBox.selectedOptions[0];
  const rows=await api('events/'+choice.value);
  show(rows,choice.dataset.label);
}
async function refresh(id){
  const data=await api('history');
  el('tools').hidden=false;
  el('hint').textContent='auth.log, secure, journalctl JSON, alerts.json или JSON TinkerSOC · до 5 МБ. '+
    (data.wazuh?'Indexer настроен.':'Для запроса к Indexer нужны параметры WAZUH_* из README.');
  historyBox.replaceChildren(new Option('Демо',''));
  for(const item of data.items){
    const option=new Option('#'+item.id+' · '+item.created+' · '+item.label,item.id);
    option.dataset.label=item.label+' / SQLite #'+item.id+' / пропущено: '+item.skipped;
    historyBox.append(option);
  }
  historyBox.value=String(id??data.items[0]?.id??'');
  await selectBatch();
}
el('year').value=new Date().getFullYear();
const local=-new Date().getTimezoneOffset();
for(let m=-720;m<=840;m+=15){
  const mins=String(Math.abs(m)%60).padStart(2,'0');
  el('zone').add(new Option('UTC'+(m<0?'−':'+')+Math.floor(Math.abs(m)/60)+':'+mins,m,false,m===local));
}
historyBox.onchange=()=>busy(selectBatch);
el('demo').onclick=demo;
el('open').onclick=()=>el('file').click();
el('file').onchange=e=>busy(async()=>{
  const file=e.target.files[0];
  e.target.value='';
  if(!file)return;
  if(file.size>5000000)throw Error('Максимальный размер файла 5 МБ');
  const text=await file.text();
  if(!online)return show(JSON.parse(text),file.name);
  if(!el('year').value || !el('year').checkValidity())throw Error('Проверь год журнала');
  const result=await api('import',{name:file.name,text,year:el('year').value,offset:el('zone').value});
  await refresh(result.id);
});
el('sync').onclick=()=>busy(async()=>refresh((await api('wazuh',{})).id));
el('save').onclick=()=>{
  const a=tag('a','');
  a.href=URL.createObjectURL(new Blob([JSON.stringify(current)],{type:'application/json'}));
  a.download='ssh-events.json';
  a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),1000);
};
demo();
if(online)busy(()=>refresh());

// TinkerOS kernel/src/logo.c and the matching font8x8_basic.h glyphs.
function drawTinker() {
  const lines = [
    "                      __                    ",
    "   _           __    a@P                    ",
    "  g@@5=y      a@@@@ yg@@_ yyyyy             ",
    " g@A@y Qg_yy_y@@F Bg@~~~@y@~@@@L            ",
    "4@@@@@L5@A@@@@@    7@yyg@F~ ^@@@            ",
    " 4@@@Ey@~           u@@W@,    ~@@___        ",
    "  \"~~~~           yy_0y@E~     R@@@@@gmPHg_ ",
    "               _a@@@@@@@@@y       `@@@@@@@@P",
    "               4@@@@@@@@@@@@       @@@@@@@@@",
    "            _y@@@@@@@@@@@@@@yy     ~@@@@@@F ",
    "           u@@@@F~@@@@@@@@@@@@      \"PFTF\"  ",
    "           a@M~    @@@@@E@@@@@              ",
    "           ``     g@@@@@\"R@@@               ",
    "                 a@@@@@@@L   `              ",
    "                 a@@- `@@g                  ",
    "                 `@@   ~@@                  ",
    "                u@@F   a@@M                 ",
    "                        `                   "
];
  const glyphs = {"0":[62,99,115,123,111,103,62,0],"4":[56,60,54,51,127,48,120,0],"5":[63,3,31,48,48,51,30,0],"7":[63,51,48,24,12,12,12,0]," ":[0,0,0,0,0,0,0,0],"_":[0,0,0,0,0,0,0,255],"a":[0,0,30,48,62,51,110,0],"@":[62,99,123,123,123,3,30,0],"P":[63,102,102,62,6,6,15,0],"g":[0,0,110,51,51,62,48,31],"=":[0,0,63,0,0,63,0,0],"y":[0,0,51,51,51,62,48,31],"A":[12,30,51,51,63,51,51,0],"Q":[30,51,51,51,59,30,56,0],"F":[127,70,22,30,22,6,15,0],"B":[63,102,102,62,102,102,63,0],"~":[110,59,0,0,0,0,0,0],"L":[15,6,6,6,70,102,127,0],"^":[8,28,54,99,0,0,0,0],"E":[127,70,22,30,22,70,127,0],"u":[0,0,51,51,51,51,110,0],"W":[99,99,99,107,127,119,99,0],",":[0,0,0,0,0,12,12,6],"\"":[54,54,0,0,0,0,0,0],"R":[63,102,102,62,54,102,103,0],"m":[0,0,51,127,127,107,99,0],"H":[51,51,51,63,51,51,51,0],"`":[12,12,24,0,0,0,0,0],"T":[63,45,12,12,12,12,30,0],"M":[99,119,127,127,107,99,99,0],"-":[0,0,0,63,0,0,0,0]};
  const canvas = el('tinker');
  const ctx = canvas.getContext('2d');
  ctx.fillStyle = '#72f1cf';
  lines.forEach((line,y) => [...line].forEach((ch,x) => {
    glyphs[ch].forEach((bits,row) => {
      for(let bit=0;bit<8;bit++){
        if(bits & (1<<bit)) ctx.fillRect(x*8+bit,y*8+row,1,1);
      }
    });
  }));
}
drawTinker();
