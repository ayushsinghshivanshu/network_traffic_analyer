(() => {
  const {h,api,fmt,pill,showError}=NTA;
  const root=document.getElementById('workspaceBody'), kind=root.dataset.kind, aid=root.dataset.aid;
  const empty=document.getElementById('workspaceEmpty'), err=document.getElementById('workspaceError');
  const section=(title,body)=>{const c=h('section',{class:'card'});c.append(h('div',{class:'card-head'},h('h2',{},title)),body);return c;};
  const table=(headers)=>{const t=h('table',{class:'tbl'}),thead=h('thead'),tr=h('tr');headers.forEach(x=>tr.append(h('th',{},x)));thead.append(tr);t.append(thead,h('tbody'));return t;};
  const noData=()=>{empty.hidden=false;};
  const td=(v,cls)=>h('td',{class:cls||''},v==null?'—':v);
  async function start(){
    if(kind==='reports') return;
    if(!aid){noData();return;}
    try{
      const d=await api(`/api/analyses/${aid}`); root.hidden=false;
      document.getElementById('workspaceActions').append(h('a',{class:'btn',href:`/analysis/${aid}`},'Full analysis report'),h('a',{class:'btn',href:'/reports'},'All reports'));
      if(kind==='packet-explorer') packets(d);
      if(kind==='traffic-analysis') traffic(d);
      if(kind==='threat-detection') threats(d);
      if(kind==='network-map') network(d);
    }catch(e){showError(err,e.message);}
  }
  function packets(d){
    const all=d.packets_index||[], protocolOptions=[...new Set(all.map(p=>p.proto).filter(Boolean))].sort();
    const search=h('input',{class:'field',id:'packetFilter',placeholder:'Search IP, protocol, port or DNS…','aria-label':'Search packets'});
    const protocol=h('select',{class:'field','aria-label':'Filter by protocol'},h('option',{value:''},'All protocols'),...protocolOptions.map(x=>h('option',{value:x},x)));
    const controls=h('div',{class:'filter-row'},search,protocol,h('span',{class:'muted small',id:'packetCount'},`${all.length.toLocaleString()} indexed packets${d.summary.packets>all.length?' · showing first 5,000':''}`));
    const t=table(['No.','Time (s)','Source','Destination','Protocol','Ports','Length']);
    const detail=h('pre',{class:'packet-detail mono'},'Select a packet to inspect its parsed header fields. Payload data is not stored in the analysis index.');
    const list=t.querySelector('tbody');
    function render(){const q=search.value.toLowerCase(), selectedProtocol=protocol.value;list.replaceChildren();const filtered=all.filter(p=>(!selectedProtocol||p.proto===selectedProtocol)&&[p.src,p.dst,p.proto,p.app,p.sport,p.dport,p.dns,p.arp].join(' ').toLowerCase().includes(q));document.getElementById('packetCount').textContent=`${filtered.length.toLocaleString()} matching packets · displaying up to 500${d.summary.packets>all.length?' · packet index limited to first 5,000':''}`;filtered.slice(0,500).forEach(p=>{const r=h('tr',{tabindex:'0',role:'button'},td(p.index),td(p.time.toFixed(6)),td(p.src,'mono'),td(p.dst,'mono'),td(p.proto),td(p.sport||p.dport?`${p.sport??'—'} → ${p.dport??'—'}`:'—'),td(`${p.size} B`));const select=()=>{detail.textContent=JSON.stringify(p,null,2);};r.addEventListener('click',select);r.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();select();}});list.append(r);});}
    search.addEventListener('input',render);protocol.addEventListener('change',render);render();
    root.append(section('Packet list',h('div',{},controls,h('div',{class:'table-wrap'},t))),section('Selected packet details',detail));
  }
  function traffic(d){
    const s=d.summary, kpis=h('div',{class:'kpis'},...[[fmt.num(s.packets),'Packets'],[fmt.bytes(s.bytes),'Captured data'],[fmt.duration(s.duration_s),'Duration'],[`${s.pps} pkt/s`,'Average rate']].map(([v,l])=>h('div',{class:'kpi'},h('b',{},v),h('span',{},l))));root.append(kpis);
    const timeline=d.timeline||{}, points=timeline.packets||[];const chart=document.createElementNS('http://www.w3.org/2000/svg','svg');chart.setAttribute('viewBox','0 0 800 190');chart.setAttribute('role','img');chart.setAttribute('aria-label','Packets per second trend');const max=Math.max(1,...points);const path=document.createElementNS(chart.namespaceURI,'polyline');path.setAttribute('fill','none');path.setAttribute('stroke','#315f91');path.setAttribute('stroke-width','3');path.setAttribute('points',points.map((v,i)=>`${20+i*(760/Math.max(1,points.length-1))},${170-(v/max)*145}`).join(' '));chart.append(path);const trend=section('Packet rate over time',h('div',{class:'trend-wrap'},chart,h('p',{class:'muted small'},`Aggregated in ${timeline.step_s||1}-second intervals.`)));
    const proto=table(['Protocol / application','Packets','Share']);(d.protocols||[]).forEach(x=>proto.querySelector('tbody').append(h('tr',{},td(x.name),td(fmt.num(x.packets)),td(`${(100*x.packets/Math.max(1,s.packets)).toFixed(1)}%`))));
    const hosts=table(['Source host','Bytes sent']);(d.top_sources||[]).forEach(x=>hosts.querySelector('tbody').append(h('tr',{},td(x.ip,'mono'),td(fmt.bytes(x.bytes)))));
    const dest=table(['Destination host','Bytes received']);(d.top_destinations||[]).forEach(x=>dest.querySelector('tbody').append(h('tr',{},td(x.ip,'mono'),td(fmt.bytes(x.bytes)))));
    const conv=table(['Source','Destination','Protocol','Bytes']);(d.conversations||[]).forEach(x=>conv.querySelector('tbody').append(h('tr',{},td(x.src,'mono'),td(x.dst,'mono'),td(x.proto),td(fmt.bytes(x.bytes)))));
    root.append(trend,section('Protocol distribution',h('div',{class:'table-wrap'},proto)),h('div',{class:'grid-2'},section('Top source hosts',h('div',{class:'table-wrap'},hosts)),section('Top destination hosts',h('div',{class:'table-wrap'},dest))),section('Top conversations',h('div',{class:'table-wrap'},conv)));
  }
  function threats(d){
    const all=d.findings||[], filter=h('select',{class:'field','aria-label':'Filter severity'},h('option',{value:''},'All severities'),...['critical','high','medium','low'].map(x=>h('option',{value:x},x.toUpperCase())));
    const t=table(['Severity','Detection','MITRE ATT&CK','Source','Time','Packet evidence','Reason / recommendation']);
    function draw(){const b=t.querySelector('tbody');b.replaceChildren();all.filter(x=>!filter.value||x.sev.toLowerCase()===filter.value).forEach(x=>{const evidence=(d.packets_index||[]).filter(p=>p.src===x.src).sort((a,b)=>Math.abs(a.time-(x.t||0))-Math.abs(b.time-(x.t||0))).slice(0,3).map(p=>`#${p.index}`).join(', ')||'Not indexed';b.append(h('tr',{},td(pill(x.sev.toLowerCase())),td(x.type),td(x.mitre),td(x.src,'mono'),td(`${x.t}s`),td(evidence),td(h('div',{},x.detail),h('div',{class:'fix'},x.fix))));});}
    filter.addEventListener('change',draw);draw();root.append(h('div',{class:'kpis'},...[[all.length,'Total findings'],[(d.severity_counts||{}).critical||0,'Critical'],[(d.severity_counts||{}).high||0,'High']].map(([v,l])=>h('div',{class:'kpi'},h('b',{},v),h('span',{},l)))),section('Detection findings',h('div',{},filter,h('div',{class:'table-wrap'},t))));
  }
  function network(d){
    const hosts=new Map(), links=new Map();(d.conversations||[]).forEach(c=>{hosts.set(c.src,(hosts.get(c.src)||0)+1);hosts.set(c.dst,(hosts.get(c.dst)||0)+1);const k=c.src+'→'+c.dst;links.set(k,c);});
    const threatHosts=new Set((d.findings||[]).map(x=>x.src));const ids=[...hosts.keys()].slice(0,24);if(!ids.length){root.append(h('p',{class:'empty'},'No IP-level conversations were found in this capture.'));return;}
    const w=900,hh=520,cx=w/2,cy=hh/2,rad=Math.min(205,80+ids.length*5),pos={};ids.forEach((ip,i)=>{const a=2*Math.PI*i/ids.length-Math.PI/2;pos[ip]=[cx+rad*Math.cos(a),cy+rad*Math.sin(a)];});
    const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');svg.setAttribute('viewBox',`0 0 ${w} ${hh}`);svg.setAttribute('role','img');svg.setAttribute('aria-label','Network host communication map');
    for(const c of links.values()){if(!pos[c.src]||!pos[c.dst])continue;const line=document.createElementNS(svg.namespaceURI,'line');line.setAttribute('x1',pos[c.src][0]);line.setAttribute('y1',pos[c.src][1]);line.setAttribute('x2',pos[c.dst][0]);line.setAttribute('y2',pos[c.dst][1]);line.setAttribute('class','map-edge');svg.append(line);}
    const hostInfo=h('div',{class:'packet-detail'},'Select a host to inspect its communication summary.');
    ids.forEach(ip=>{const [x,y]=pos[ip],g=document.createElementNS(svg.namespaceURI,'g'),circle=document.createElementNS(svg.namespaceURI,'circle'),label=document.createElementNS(svg.namespaceURI,'text');circle.setAttribute('cx',x);circle.setAttribute('cy',y);circle.setAttribute('r',Math.min(22,11+hosts.get(ip)));circle.setAttribute('class',threatHosts.has(ip)?'map-node threat-node':'map-node');label.setAttribute('x',x);label.setAttribute('y',y+38);label.setAttribute('text-anchor','middle');label.setAttribute('class','map-label');label.textContent=ip;g.setAttribute('tabindex','0');g.setAttribute('role','button');g.setAttribute('aria-label',`Inspect host ${ip}`);g.style.cursor='pointer';const inspect=()=>{const sent=(d.conversations||[]).filter(c=>c.src===ip),received=(d.conversations||[]).filter(c=>c.dst===ip),bytes=[...sent,...received].reduce((n,c)=>n+c.bytes,0);hostInfo.textContent=`Host: ${ip}\nThreat-associated: ${threatHosts.has(ip)?'Yes':'No'}\nOutgoing conversations: ${sent.length}\nIncoming conversations: ${received.length}\nBytes across listed conversations: ${bytes.toLocaleString()}`;};g.addEventListener('click',inspect);g.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();inspect();}});g.append(circle,label);svg.append(g);});
    root.append(section('Host communication graph',h('div',{class:'map-wrap'},svg,h('p',{class:'muted small'},`Showing ${ids.length} hosts and ${links.size} directed conversations. Select a host for details. Red nodes indicate hosts appearing as a finding source. The graph uses the top conversation data available in this report.`))),section('Selected host',hostInfo));
  }
  start();
})();
