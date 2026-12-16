(() => {
  const {h,api,fmt,pill,showError}=NTA;
  const rows=document.getElementById('historyRows'),err=document.getElementById('historyError');
  (async()=>{
    try{
      const {analyses}=await api('/api/analyses');
      document.getElementById('historyLoading').hidden=true;
      document.getElementById('historyCount').textContent=`${analyses.length} saved reports`;
      if(!analyses.length){document.getElementById('historyEmpty').hidden=false;return;}
      document.getElementById('historyTable').hidden=false;
      analyses.forEach(a=>{
        const files=h('div',{class:'btn-row'},
          h('a',{class:'btn',href:`/analysis/${a.id}`},'Open report'),
          h('a',{class:'btn',href:`/api/analyses/${a.id}/files/findings.csv`},'Findings CSV'),
          h('a',{class:'btn',href:`/api/analyses/${a.id}/files/timeline.csv`},'Timeline CSV'),
          h('a',{class:'btn',href:`/api/analyses/${a.id}/files/protocols.csv`},'Protocols CSV'));
        rows.append(h('tr',{},h('td',{},h('b',{},a.pcap_name)),h('td',{},fmt.date(a.created_at)),h('td',{class:'num'},fmt.num(a.packets)),h('td',{class:'num'},a.findings),h('td',{},pill((a.risk.label||'low').toLowerCase())),h('td',{},files)));
      });
    }catch(e){showError(err,e.message);document.getElementById('historyLoading').hidden=true;}
  })();
})();
