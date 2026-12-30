"use strict";
const $=s=>document.querySelector(s);
const state={user:null,view:"overview",request:0,live:false,polling:false};
const levels=["critical","high","medium","low","info"];
const kinds=["auth_failure","auth_success","web_request","file_change","malware_detection","policy_violation","network_event","system_event"];
const labels={overview:"Overview",events:"Events",alerts:"Alerts",incidents:"Incidents",admin:"Administration"};
const editable=()=>state.user?.role!=="viewer";

function e(tag,props={},...children){
  const n=document.createElement(tag);
  for(const [k,v] of Object.entries(props)){
    if(k==="class")n.className=v;
    else if(k.startsWith("on"))n.addEventListener(k.slice(2),v);
    else if(k==="text")n.textContent=v;
    else if(k==="value")n.value=v;
    else if(k==="checked")n.checked=v;
    else if(k==="hidden")n.hidden=v;
    else n.setAttribute(k,String(v));
  }
  for(const child of children.flat(Infinity)){
    if(child==null)continue;
    n.append(child instanceof Node?child:document.createTextNode(String(child)));
  }
  return n;
}
function notice(message,error=false){
  const n=$("#feedback");n.hidden=false;n.className=error?"error":"";n.textContent=message;
}
function clearNotice(){$("#feedback").hidden=true}
async function api(path,body){
  const opts={credentials:"same-origin"};
  if(body!==undefined){
    opts.method="POST";
    opts.headers={"Content-Type":"application/json","X-CSRF-Token":state.user?.csrf||""};
    opts.body=JSON.stringify(body);
  }
  const r=await fetch("/api/"+path,opts);
  let data;
  try{data=await r.json()}catch{throw new Error("Unexpected server response")}
  if(!r.ok){
    if(r.status===401&&path!=="login"&&state.user){showLogin();throw new Error("Session expired. Sign in again.")}
    throw new Error(data.error||"Request failed");
  }
  return data;
}
function task(fn){return async ev=>{ev?.preventDefault();try{await fn(ev)}catch(err){notice(err.message,true)}}}
function button(text,fn,style="ghost"){
  return e("button",{type:"button",class:style,onclick:task(fn)},text);
}
function badge(label,type){
  return e("span",{class:type+" "+label},label);
}
function table(headers,rows){
  if(!rows.length)return e("div",{class:"empty"},"No records match this view.");
  return e("div",{class:"scroll"},e("table",{},
    e("thead",{},e("tr",{},headers.map(h=>e("th",{scope:"col"},h)))),
    e("tbody",{},rows.map(row=>e("tr",{},row.map(value=>e("td",{},value??"—")))))));
}
function panel(title,sub,...contents){
  return e("section",{class:"panel"},e("header",{class:"panel-head"},e("div",{},e("h2",{},title),sub?e("p",{},sub):null)),...contents);
}
function label(text,node){return e("label",{},text,node)}
function input(name,props={}){return e("input",{name,...props})}
function select(name,values,selected="",empty=null){
  const n=e("select",{name},empty?e("option",{value:""},empty):null,values.map(v=>e("option",{value:v},v.replaceAll("_"," "))));
  n.value=selected;return n;
}
function formData(f){return Object.fromEntries(new FormData(f))}
function formatTime(x){return x?x.replace("T"," ").replace("+00:00"," UTC"):"—"}
function metric(title,value,foot,style=""){
  return e("div",{class:"metric "+style},e("span",{class:"metric-label"},title),e("strong",{},value),e("small",{},foot));
}
function chartRow(name,value,max,style=""){
  return e("div",{class:"chart-row"},e("span",{},name),e("progress",{max:Math.max(1,max),value,class:style,"aria-label":name}),e("strong",{},value));
}
function showLogin(){
  state.user=null;state.request++;$("#workspace").hidden=true;$("#login").hidden=false;
  if($("#modal").open)$("#modal").close();
}
function showWorkspace(user){
  state.user=user;$("#login").hidden=true;$("#workspace").hidden=false;
  $("#adminNav").hidden=user.role!=="admin";
  $("#demo").hidden=!editable();
  $("#account").textContent=user.username+" · "+user.role;
  setView("overview");
}
function modal(title,body){
  const d=$("#modal");
  $("#modalContent").replaceChildren(e("div",{class:"modal-head"},e("h2",{},title),button("Close",()=>d.close())),body);
  if(!d.open)d.showModal();
}
async function setView(view){
  if(!state.user)return;
  state.view=view;const request=++state.request;
  $("#title").textContent=labels[view];$("#crumb").textContent=labels[view];
  $("#nav").querySelectorAll("button").forEach(b=>b.classList.toggle("active",b.dataset.view===view));
  $("#content").replaceChildren(e("div",{class:"empty"},"Loading…"));
  try{
    const content=await ({overview,events,alerts,incidents,admin})[view]();
    if(request===state.request&&state.user)$("#content").replaceChildren(content);
  }catch(err){if(request===state.request&&state.user){notice(err.message,true);$("#content").replaceChildren(e("div",{class:"empty"},"Unable to load this section."))}}
}
async function overview(){
  const d=await api("overview");
  const counts=new Map(d.severity.map(s=>[s.severity,s.total]));
  const days=new Map(d.trend.map(s=>[s.day,s.total]));
  const trend=[];
  for(let i=6;i>=0;i--){const dt=new Date();dt.setUTCDate(dt.getUTCDate()-i);const day=dt.toISOString().slice(0,10);trend.push([day.slice(5),days.get(day)||0])}
  const max=Math.max(1,...trend.map(x=>x[1]));
  const severityMax=Math.max(1,...counts.values());
  const live=d.self_monitor;
  state.live=!!live;
  return e("div",{},
    live?panel("Live self-monitoring","Actual CyberSOC activity · separate from demo events · no external devices connected",
      e("div",{class:"metrics"},
        metric("LIVE EVENTS · 24H",live.events_24h,"Source: "+live.source),
        metric("SUCCESSFUL SIGN-INS",live.signins,"Actual sign-in events"),
        metric("FAILED SIGN-INS",live.failed_signins,"Three within five minutes trigger an alert","open"),
        metric("DENIED REQUESTS",live.denials,"Rate-limited security records")),
      e("p",{class:"muted"},"Last live event: "+formatTime(live.latest)+" · Refreshes every 15 seconds while this overview is open"),
      button("View live events",async()=>{await setView("events");const q=$('#content input[name="q"]');if(q){q.value=live.source;q.form.requestSubmit();}})):null,
    e("div",{class:"metrics"},
      metric("EVENTS · 24 HOURS",d.events_24h,d.sources+" active sources"),
      metric("OPEN ALERTS",d.open_alerts,"Awaiting or in triage","open"),
      metric("CRITICAL ALERTS",d.critical_alerts,"Unresolved priority alerts","critical"),
      metric("ACTIVE INCIDENTS",d.active_incidents,"Open or investigating")),
    e("div",{class:"grid2"},
      panel("Event volume","Last seven days · UTC",trend.map(([day,value])=>chartRow(day,value,max))),
      panel("Alert severity","Open and acknowledged alerts",levels.map(l=>chartRow(l,counts.get(l)||0,severityMax,l)))),
    panel("Recent alerts","Latest detections",
      table(["Alert","Severity","Entity","Status","Last seen"],d.recent_alerts.map(a=>[a.title,badge(a.severity,"severity"),a.entity,badge(a.status,"status"),formatTime(a.last_seen)])),
      e("div",{class:"actions"},button("View all alerts",()=>setView("alerts")))));
}
async function events(){
  const severity=select("severity",levels,"","All severities");
  const kind=select("kind",kinds,"","All types");
  const search=input("q",{placeholder:"Search source, IP, target…",maxlength:120});
  const result=e("div");
  const load=async()=>{
    const q=new URLSearchParams({severity:severity.value,kind:kind.value,q:search.value});
    const data=await api("events?"+q);
    result.replaceChildren(table(["Time (UTC)","Severity","Source","Type","IP","Message"],data.map(a=>[
      formatTime(a.timestamp),badge(a.severity,"severity"),a.source,a.kind.replaceAll("_"," "),a.ip||"—",a.message+(a.target?" · "+a.target:"")
    ])));
  };
  const f=e("form",{class:"filters",onsubmit:task(load)},label("Severity",severity),label("Event type",kind),label("Search",search),e("button",{class:"primary"},"Filter"));
  await load();
  return panel("Event stream","Latest 200 matching events",f,result);
}
async function alerts(){
  const status=select("status",["open","acknowledged","closed"],"","All statuses");
  const result=e("div");
  const load=async()=>{
    const data=await api("alerts?"+new URLSearchParams({status:status.value}));
    result.replaceChildren(table(["Alert","Severity","Entity","Count","Status","Last seen","Actions"],data.map(a=>{
      const actions=e("div",{class:"actions"});
      if(editable()){
        actions.append(button(a.status==="closed"?"Reopen":a.status==="open"?"Acknowledge":"Close",async()=>{
          const next=a.status==="closed"?"open":a.status==="open"?"acknowledged":"closed";
          await api("alerts/"+a.id+"/status",{status:next});
          notice("Alert updated.");await load();
        },"small"),button("Create incident",()=>openIncidentForm(a),"small"));
      }else actions.append("Read only");
      return [a.title,badge(a.severity,"severity"),a.entity,a.count,badge(a.status,"status"),formatTime(a.last_seen),actions];
    })));
  };
  await load();
  return panel("Alert queue","Rule detections for analyst review",e("div",{class:"filters"},label("Status",status),button("Filter",load)),result);
}
function openIncidentForm(alert=null){
  const title=input("title",{required:"",maxlength:180,value:alert?alert.title:""});
  const desc=e("textarea",{name:"description",maxlength:3000,placeholder:"Describe context, impact and initial evidence"});
  desc.value=alert?"Linked alert #"+alert.id+" · "+alert.entity:"";
  const sev=select("severity",levels,alert?.severity||"medium");
  modal("Create incident",e("form",{onsubmit:task(async ev=>{
    const data=formData(ev.target);
    if(alert)data.alert_id=alert.id;
    await api("incidents",data);
    $("#modal").close();notice("Incident created.");await setView("incidents");
  })},label("Title",title),label("Severity",sev),label("Description",desc),e("button",{class:"primary"},"Create incident")));
}
async function openIncident(id){
  const {incident:i,notes}=await api("incidents/"+id);
  const content=e("div",{class:"detail"},
    e("h3",{},i.title),
    e("div",{class:"actions"},badge(i.severity,"severity"),badge(i.status,"status"),i.alert_id?"Alert #"+i.alert_id:"Manual incident"),
    e("p",{},i.description||"No description"),
    e("small",{class:"muted"},"Created "+formatTime(i.created_at)));
  if(editable()){
    const s=select("status",["open","investigating","resolved"],i.status);
    content.append(e("form",{class:"inline-form",onsubmit:task(async ev=>{
      await api("incidents/"+id+"/status",formData(ev.target));notice("Incident updated.");
      await openIncident(id);await setView("incidents");
    })},label("Status",s),e("button",{class:"primary"},"Update")));
  }
  content.append(e("h3",{},"Investigation notes"),
    notes.length?notes.map(n=>e("div",{class:"note"},e("small",{},n.username+" · "+formatTime(n.created_at)),e("p",{},n.note))):e("p",{class:"muted"},"No investigation notes yet."));
  if(editable())content.append(e("form",{onsubmit:task(async ev=>{
    await api("incidents/"+id+"/notes",formData(ev.target));await openIncident(id);
  })},label("New note",e("textarea",{name:"note",required:"",maxlength:2000})),e("button",{class:"primary"},"Add note")));
  modal("Incident #"+id,content);
}
async function incidents(){
  const data=await api("incidents");
  return panel("Incident register","Investigation, tracking and resolution",
    editable()?e("div",{class:"actions"},button("Create incident",()=>openIncidentForm(),"primary")):null,
    table(["Incident","Severity","Status","Owner","Updated",""],data.map(i=>[
      i.title,badge(i.severity,"severity"),badge(i.status,"status"),i.owner_name,formatTime(i.updated_at),button("Investigate",()=>openIncident(i.id),"small")
    ])));
}
async function admin(){
  const [users,keys,audit]=await Promise.all([api("users"),api("keys"),api("audit")]);
  const userForm=e("form",{class:"inline-form",onsubmit:task(async ev=>{
    const f=ev.target;await api("users",formData(f));f.reset();notice("User created.");await setView("admin");
  })},label("Username",input("username",{required:"",maxlength:40})),label("Role",select("role",["viewer","analyst","admin"],"viewer")),
    label("Password (12+ characters)",input("password",{type:"password",minlength:12,maxlength:128,required:"",autocomplete:"new-password"})),e("button",{class:"primary"},"Add user"));
  const keyForm=e("form",{class:"inline-form",onsubmit:task(async ev=>{
    const d=await api("keys",formData(ev.target));ev.target.reset();
    modal("Ingestion key created",e("div",{},e("p",{},"Copy this key now. It will not be displayed again."),e("p",{class:"code"},d.token),e("p",{class:"muted"},"It authorizes event ingestion only. Keep it outside source control.")));
    await setView("admin");
  })},label("Source label",input("label",{required:"",maxlength:80,placeholder:"e.g. local Linux log importer"})),e("button",{class:"primary"},"Issue key"));
  return e("div",{},
    panel("User access","Role-based access: admin, analyst and read-only viewer",userForm,
      table(["Username","Role","Created"],users.map(u=>[u.username,u.role,formatTime(u.created_at)]))),
    panel("Ingestion keys","Receive events from trusted sources",keyForm,
      table(["Label","Status","Created",""],keys.map(k=>[k.label,k.revoked?"Revoked":"Active",formatTime(k.created_at),k.revoked?"—":button("Revoke",async()=>{
        if(!confirm("Revoke this ingestion key?"))return;
        await api("keys/"+k.id+"/revoke",{});notice("Key revoked.");await setView("admin");
      },"small")]))),
    panel("Audit trail","Latest 300 administrative and operational actions",
      table(["Timestamp","Actor","Action","Detail"],audit.map(a=>[formatTime(a.timestamp),a.actor,a.action,a.detail]))));
}

$("#loginForm").addEventListener("submit",async ev=>{
  ev.preventDefault();$("#loginError").textContent="";
  const form=ev.target,submit=form.querySelector("button");submit.disabled=true;
  try{
    const u=await api("login",formData(form));form.reset();showWorkspace(u);
  }catch(err){$("#loginError").textContent=err.message}
  finally{submit.disabled=false}
});
$("#nav").addEventListener("click",ev=>{const b=ev.target.closest("button[data-view]");if(b){clearNotice();setView(b.dataset.view)}});
$("#refresh").addEventListener("click",()=>setView(state.view));
$("#demo").addEventListener("click",task(async()=>{
  const d=await api("demo",{});notice("Demo data: "+d.inserted+" events and "+d.new_alerts+" new alerts.");await setView(state.view);
}));
$("#logout").addEventListener("click",task(async()=>{await api("logout",{});showLogin()}));
(async()=>{try{showWorkspace(await api("me"))}catch{showLogin()}})();

// Poll only the visible live overview, without disturbing investigation forms.
setInterval(async()=>{
  if(!state.live||!state.user||state.view!=="overview"||document.hidden||state.polling)return;
  if($("#modal").open)return;
  const request=state.request;
  state.polling=true;
  try{
    const content=await overview();
    if(request===state.request&&state.user&&state.view==="overview"){
      $("#content").replaceChildren(content);
    }
  }catch{
    // A transient network error is retried on the next visible polling cycle.
  }finally{state.polling=false;}
},15000);
