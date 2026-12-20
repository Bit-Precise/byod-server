// Run the actual embedded module against a deterministic, isolated browser.
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {setImmediate as tick} from 'node:timers/promises';

const code = readFileSync(new URL('dist/app.js', import.meta.url), 'utf8')
  .replace('export {};', '');
const origin = 'https://exam.cs.ac.cn';
const bridge = 'grips://exam.cs.ac.cn';
const auth = {csrf_token:'test-csrf', capabilities:{diagnostics:true}};
const json = (value, status=200) => new Response(JSON.stringify(value), {status});
const config = {
  exam:{id:'private-id',source_origin:'https://private.invalid',name:'private-name'},
  policy:{document:{}},
  tunnel:{protocol:'vless',transport:'xhttp',mode:'packet-up',encryption:'none',
    endpoint:origin+'/v1/xhttp/'},
};
const session = 'private-session';
const ticket = 'eeeeeeee-aaaa-bbbb-cccc-dddddddddddd';
const target = new URL(origin+'/private-id');

function shell(startup = false, initial = '?violation=background', responses = [], traces = '') {
  const elements = new Map(), timers = new Map(), listeners = new Map();
  const business = [], deliveries = [], requests = [], grants = [], messages = [];
  const removed = [], logouts = [];
  const element = () => ({hidden:true,children:[],replaceChildren(){this.children=[];},
    append(...nodes){this.children.push(...nodes);},addEventListener(){},focus(){}});
  function find(k) {
    if (!elements.has(k)) elements.set(k,element());
    return elements.get(k);
  }
  const parent = {postMessage:m => messages.push(m)};
  const location = new URL(origin+'/'+initial);
  const window = {
    parent, top:parent, location, history:{replaceState(_s,_t,url){location.href=url;}},
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type,[]);
      listeners.get(type).push(fn);
    },
    setTimeout(fn,ms) {timers.set(fn,ms);return fn;},
    clearTimeout(fn) {timers.delete(fn);},
    setInterval(fn,ms) {timers.set(fn,ms);return fn;},
    clearInterval(fn) {timers.delete(fn);},
  };
  let now = 0;
  const events = [], queue = [...responses];
  const context = {window, document:{documentElement:{dataset:{startupDiagnostics:String(startup),traces}},querySelector:find,createElement:element},
    localStorage:{getItem:()=> 'private-token',removeItem(key){removed.push(key);},setItem(){}},
    performance:{now:()=>now}, navigator:{userAgent:'private-UA BYODBrowser/160.0.8195.45'},
    location,URL,URLSearchParams,crypto,AbortController,AbortSignal,TypeError,TextEncoder,btoa,
    setTimeout:window.setTimeout,
    async fetch(url,init) {
      const path = new URL(url,origin).pathname;
      if (path === '/v1/browser/diagnostics/startup') {
        requests.push(init);
        events.push(JSON.parse(init.body));
        return json({code:'abcdabcdabcd'},202);
      }
      if (path === '/v1/browser/diagnostics/grant') {
        grants.push(init);
        return json({nonce:'a'.repeat(43),binding:'b'.repeat(32)});
      }
      if (path === '/v1/browser/diagnostics') {
        requests.push(init);
        events.push(JSON.parse(init.body));
        return deliveries.shift() ?? json({},202);
      }
      business.push(path);
      if (path === '/auth/logout') logouts.push(init);
      const response = queue.shift();
      if (response instanceof Error) throw response;
      assert(response,'unexpected business request');
      return response;
    },
  };
  const api = runInNewContext(code+'\n({diagnostics,controlRequest,loadAvailableExams,selectExam,startExam,showReady,completeCurrent})',context);
  function emit(type,data) {
    for (const fn of listeners.get(type) || []) fn(data);
  }
  function handshake(enabled=true,source=parent,from=bridge,timing={}) {
    for (const type of ['diagnosticCapability','ready']) emit('message',
      {source,origin:from,data:{channel:'byod-browser',type,enabled,...timing}});
  }
  function enable() {handshake();api.diagnostics.account(auth);}
  async function run(ms) {
    const entry = [...timers].find(([,value]) => value === ms);
    assert(entry,'timer missing '+ms);
    timers.delete(entry[0]);now+=ms;
    await entry[0]();
    await tick();
  }
  return {...api,events,requests,grants,queue,deliveries,find,handshake,enable,emit,run,
    advance:ms=>{now+=ms;},business,messages,removed,logouts,location};
}

test('entry removes both notices and signs out independently of diagnostics',async()=>{
  const html=readFileSync(new URL('dist/index.html',import.meta.url),'utf8');
  assert.doesNotMatch(html,/考试期间会记录|为排查故障|diagnostic-notice/);
  assert.match(html,/id="logout"[^>]*hidden>Sign out/);
  for(const exams of [[],[config.exam]]){
    const s=shell();
    s.queue.push(json({csrf_token:auth.csrf_token}),json(exams),new Response(null,{status:204}));
    await s.loadAvailableExams();
    assert.equal(s.find('#logout').hidden,false);
    assert.equal(s.find('#exam-list').children.length,exams.length);
    await s.find('#logout').onclick();
    assert.deepEqual(s.business,['/auth/me','/v1/exams/available','/auth/logout']);
    assert.equal(s.logouts[0].method,'POST');
    assert.equal(s.logouts[0].credentials,'same-origin');
    assert.equal(s.logouts[0].headers['X-CSRF-Token'],auth.csrf_token);
    assert.deepEqual(s.removed,['byod.browser_token','byod.session_id','byod.exam_id']);
    assert.equal(s.location.search,'');
    assert.equal(s.find('#exam-list').children.length,0);
    assert.equal(s.find('#logout').hidden,true);
    assert.equal(s.find('#login').hidden,false);
    assert.equal(s.find('#status').textContent,'Signed out');
  }
});

test('failed logout can be retried, simultaneous selection and duplicate logout are blocked',async()=>{
  const s=shell();s.handshake();
  let resolve;
  s.queue.push(json(auth),json([config.exam]),new Promise(r=>{resolve=r;}),json({},401));
  await s.loadAvailableExams();
  await tick();
  const logout=s.find('#logout');
  const pending=logout.onclick();
  assert.equal(logout.disabled,true);
  await logout.onclick();
  await s.selectExam(config.exam);
  resolve(json({},503));
  await pending;
  assert.equal(s.logouts.length,1);
  assert.equal(s.removed.length,0);
  assert.equal(logout.disabled,false);
  assert.match(s.find('#status').textContent,/try again/);
  await logout.onclick();
  assert.equal(s.diagnostics.nativeConfig().diagnosticNonce,undefined);
  assert.equal(s.find('#login').hidden,false);
  assert.equal(logout.hidden,true);
  assert.deepEqual(s.business,['/auth/me','/v1/exams/available','/auth/logout','/auth/logout']);
});

test('logout is hidden before login and during an active exam, available after submission',async()=>{
  const s=shell(false,'',[json({},401)]);
  await tick();
  assert.equal(s.find('#logout').hidden,true);
  s.queue.push(json(auth),json([config.exam]));
  await s.loadAvailableExams();
  s.showReady(target,config,session);
  assert.equal(s.find('#logout').hidden,true);
  await s.find('#logout').onclick();
  assert.equal(s.logouts.length,0);
  const ended=shell(false,'?ended=1',[json(auth),new Response(null,{status:204})]);
  await tick();
  assert.equal(ended.find('#logout').hidden,false);
  await ended.find('#logout').onclick();
  assert.deepEqual(ended.business,['/auth/me','/auth/logout']);
  assert.equal(ended.find('#login').hidden,false);
});

test('both trusted capability and pilot required, pagehide clears the grant',async()=>{
  const s=shell();
  s.diagnostics.account(auth);
  s.handshake(true,{}); s.handshake(true,undefined,'https://fake.invalid'); s.handshake(false);
  s.diagnostics.fail('script','exception');
  assert.equal(s.grants.length,0);
  s.diagnostics.account({...auth, capabilities:{diagnostics:false}});
  s.handshake();
  assert.equal(s.grants.length,0);
  s.diagnostics.account(auth);await tick();
  assert.equal(s.grants.length,1);
  assert.equal(s.diagnostics.nativeConfig().diagnosticNonce.length,43);
  s.emit('pagehide');
  assert.equal(s.diagnostics.nativeConfig().diagnosticNonce,undefined);
  s.diagnostics.fail('script','exception');
  assert.equal(s.events.length,0);
});

test('valid empty list and expected authentication responses are not issues',async()=>{
  const s=shell();s.handshake();
  s.queue.push(json(auth),json([]),json({},403),json({},410),json({},401));
  await s.loadAvailableExams();
  assert.equal(s.find('#entry-error').textContent,'暂无可用考试');
  await s.selectExam(config.exam);
  await s.selectExam(config.exam);
  await s.loadAvailableExams();
  assert.equal(s.events.length,0);
  assert.equal(s.business.length,5);
});

test('list failure classifications keep the UI and strip private data',async()=>{
  for (const [reply,reason] of [[json('private-name',503),'http_5xx'],
    [new Response('private-token'),'invalid_json'],[json({email:'private-name'}),'invalid_response'],
    [new Error('private-email'),'network']]) {
    const s=shell();s.handshake();s.queue.push(json(auth),reply);
    await s.loadAvailableExams(); await tick();
    assert.equal(s.find('#entry-error').textContent,'暂无可用考试');
    assert.equal(s.events.length,1);
    assert.equal(s.events[0].reason,reason);
    assert.equal(s.events[0].stage,'exam_list');
    assert.equal(s.events[0].browser_version,'160.0.8195.45');
    assert.equal(s.requests[0].referrerPolicy,'no-referrer');
    assert.equal(s.requests[0].redirect,'error');
    assert.equal(s.requests[0].headers['X-CSRF-Token'],auth.csrf_token);
    assert.doesNotMatch(s.requests[0].body,/private|csrf|https:|ticket|email/);
    assert.equal(s.find('#diagnostic-state').textContent,'诊断服务已接收');
  }
});

test('409 active resumes and invalid ticket is separated from start failure',async()=>{
  const s=shell();s.enable();
  s.queue.push(json({state:'active'},409),json({ticket,protocol:'vless',endpoint_id:'private-id'}));
  await s.startExam(target, config,session);
  assert.equal(s.events.length,0);
  assert.equal(s.find('#launch').textContent,'Open exam');
  assert(s.messages.some(m=>m.name==='setByodTunnelConfig' && m.args[0].diagnosticNonce));
  s.queue.push(json({state:'active',session_id:session}),json({ticket:'private-bad'}));
  await s.startExam(target,config,session);
  assert.equal(s.events[0].reason,'invalid_ticket');
  assert.doesNotMatch(s.requests[0].body,/private|eeeeeeee|https:/);
});

test('heartbeat alerts only at three consecutive failures and resets on recovery',async()=>{
  const s=shell();s.enable();
  for (let i=0;i<2;i++) s.diagnostics.heartbeat(false);
  assert.equal(s.events.length,0);
  s.diagnostics.heartbeat(true);
  for(let i=0;i<7;i++) s.diagnostics.heartbeat(false,{status:503});
  assert.equal(s.events.length,1);
  s.advance(61000);
  s.diagnostics.heartbeat(true);
  for(let i=0;i<3;i++) s.diagnostics.heartbeat(false);
  await tick();
  assert.equal(s.events.length,2);
});

test('slow submission stays outcome_unknown, never retried by diagnostics',async()=>{
  const s=shell();s.enable();
  s.showReady(target,config,session);
  let finish;
  s.queue.push(new Promise(resolve=>{finish=resolve;}));
  s.deliveries.push(new Response('',{status:429,headers:{'Retry-After':'2'}}));
  const pending = s.completeCurrent();
  await s.run(30000);
  await s.run(2000);
  finish(json({},503));
  assert.equal(await pending,false);
  assert.equal(s.events.length,2);
  assert.equal(s.events[0].reason,'outcome_unknown');
  assert.equal(s.events[0].event_id,s.events[1].event_id);
  assert.equal(s.business.length,1);
  assert.doesNotMatch(s.requests[0].body,/private|token|ticket|https:/);
});

test('only own script errors, bounded breadcrumbs, no cross-login retry',async()=>{
  const s=shell();s.enable();
  s.emit('error',{filename:'https://other.invalid',error:new Error('private')});
  for(let i=0;i<21;i++)s.diagnostics.step('config');
  const error={filename:origin+'/exam-assets/app.js',error:new TypeError('private'),
               message:'private',lineno:52,colno:3};
  s.deliveries.push(new Response('',{status:429,headers:{'Retry-After':'1'}}));
  s.emit('error',error);s.emit('error',error);await tick();
  assert.equal(s.events.length,1);
  assert.equal(s.events[0].exception_type,'TypeError');
  assert.equal(s.events[0].steps.length,12);
  assert.doesNotMatch(s.requests[0].body,/private|https:/);
  s.diagnostics.account({...auth,csrf_token:'new-login'});
  await s.run(1000);
  assert.equal(s.requests.length,1);
});

test('public mode admits only fixed pre-login failures in supported windows',async()=>{
  for (const [all,enabled] of [[true,true],[true,false],[false,true]]) {
    const s=shell(all);
    s.handshake(enabled);
    s.queue.push(json({secret:'private-email'},503));
    await s.loadAvailableExams();
    await tick();
    assert.equal(s.requests.length,all && enabled ? 1 : 0);
    if (s.requests.length) {
      assert.equal(s.requests[0].credentials,'omit');
      assert.equal(s.requests[0].referrerPolicy,'no-referrer');
      assert.deepEqual(s.events[0],{schema:1,component:'exam_ui',stage:'account_lookup',
        reason:'http_5xx',browser_version:'160.0.8195.45'});
      assert.equal(s.find('#diagnostic-state').textContent,'诊断服务已接收');
    }
  }
});

test('startup, login capability, list and start use only fixed measurements',async()=>{
  const s=shell(true,'',[json(auth),json([])],'startup login exam_list exam_start xhttp crash');
  s.handshake(true,undefined,bridge,{processMs:900,bridgeMs:200});
  await tick();
  assert.deepEqual(s.events.map(e=>e.stage),['startup','exam_list']);
  assert.deepEqual(s.events[0].timings_ms,[900,200]);
  assert.equal(s.requests[0].credentials,'omit');
  assert.equal(s.requests[0].referrerPolicy,'no-referrer');
  assert.equal(s.events[0].event_id,undefined);
  assert.equal(s.diagnostics.tracing('login'),true);
  assert.equal(s.diagnostics.nativeConfig().traceTunnel,true);
  assert.equal(s.diagnostics.nativeConfig().traceCrash,true);
  s.queue.push(json({state:'active',session_id:session}),json({ticket,protocol:'vless',endpoint_id:'private-id'}));
  await s.startExam(target,config,session);
  assert.equal(s.events.at(-1).stage,'start');
  assert.equal(s.events.at(-1).timings_ms.length,2);
  for(const e of s.events)assert.doesNotMatch(JSON.stringify(e),/private|csrf|https:|ticket|email|eeeeeeee/);
  assert.equal(s.find('#diagnostic').hidden,true);
});

test('opt out and individual switches suppress successful timings without suppressing errors',async()=>{
  const s=shell(true,'',[json(auth),json([])],'xhttp');
  s.handshake(false);
  await tick();
  assert.equal(s.events.length,0);
  s.handshake();
  await tick();
  assert.equal(s.diagnostics.nativeConfig().traceTunnel,true);
  assert.equal(s.diagnostics.nativeConfig().traceCrash,false);
  s.diagnostics.measure('start',0,100,200);
  s.diagnostics.fail('start','network',{elapsed:75});
  await tick();
  assert.equal(s.events.length,1);
  assert.equal(s.events[0].timings_ms,undefined);
});

test('a fast list waits for trusted capability and keeps installation separate from the body',async()=>{
  const s=shell(true,'',[json(auth),json([])],'startup exam_list timeline');
  await tick();
  assert.equal(s.events.length,0);
  const installation='f'.repeat(32);
  s.handshake(true,undefined,bridge,{installation,processMs:60,bridgeMs:2});
  await tick();
  assert.deepEqual(s.events.map(e=>e.stage),['startup','exam_list']);
  for (const r of [...s.requests,...s.grants]) {
    assert.equal(r.headers['X-BYOD-Installation'],installation);
    assert.match(r.headers['X-BYOD-Visit'],/^[0-9a-f]{32}$/);
    assert.equal(r.headers['X-BYOD-Visit'],s.requests[0].headers['X-BYOD-Visit']);
    assert.ok(!r.body.includes(installation));
  }
  s.diagnostics.account({...auth,csrf_token:'rotated'});
  assert.equal(s.grants.at(-1).headers['X-BYOD-Visit'],undefined);
});

test('successful submission is sent once even when the native bridge is late',async()=>{
  const s=shell(true,'?violation=background',[],'exam_complete timeline');
  const id='x'.repeat(24);
  s.diagnostics.submitted(id,11.2);
  s.diagnostics.submissionAccount(auth);
  assert.equal(s.events.length,0);
  s.handshake(true,undefined,bridge,{installation:'not-valid'});
  s.diagnostics.submissionAccount(auth);
  assert.equal(s.events.length,1);
  assert.equal(s.events[0].stage,'complete');
  assert.deepEqual(s.events[0].timings_ms,[11]);
  assert.equal(s.requests[0].headers['X-BYOD-Session'],id);
  assert.equal(s.requests[0].headers['X-BYOD-Installation'],undefined);
  assert.ok(!s.requests[0].body.includes(id));
  assert.equal(s.requests[0].keepalive,true);
});

test('user correlation can be disabled independently of submission timings',async()=>{
  const s=shell(true,'?violation=background',[],'exam_complete');
  s.handshake(true,undefined,bridge,{installation:'d'.repeat(32)});
  s.diagnostics.account(auth);
  s.showReady(target,config,'x'.repeat(24));
  s.queue.push(json({state:'ended'}),json(auth));
  assert.equal(await s.completeCurrent(),true);
  await tick();
  assert.equal(s.events.length,1);
  assert.equal(s.requests[0].headers['X-BYOD-Session'],undefined);
  assert.equal(s.requests[0].headers['X-BYOD-Installation'],undefined);
  assert.equal(s.requests[0].headers['X-BYOD-Visit'],undefined);
});

test('device snapshots need the trusted window and their own switch, and stay off business requests', async()=>{
  for (const enabled of [true,false]) {
    const s=shell(true,'',[json(auth), json([])], 'startup exam_list'+(enabled?' device':''));
    assert.equal(s.messages.find(m=>m.type==='diagnosticProbe').device,enabled);
    const device={build:26100,model:'示例型号',fingerprint:'b'.repeat(64),serial:'must not pass'};
    s.handshake(true,{},bridge,{device});
    await tick();
    assert.equal(s.requests.length,0);
    s.handshake(true,undefined,bridge,{processMs:123,bridgeMs:22,device});
    await tick();
    assert.equal(s.requests.length,2);
    assert.equal(s.grants.length,1);
    for (const request of [...s.requests,...s.grants]) {
      const header=request.headers['X-BYOD-Device'];
      assert.equal(request.headers['X-BYOD-Installation'],undefined);
      assert.equal(request.body.includes(device.fingerprint),false);
      if (!enabled) {assert.equal(header,undefined);continue;}
      const value=JSON.parse(Buffer.from(header,'base64').toString());
      assert.equal(value.build,device.build);
      assert.equal(value.model,device.model);
      assert.equal(value.fingerprint,device.fingerprint);
      assert.equal(value.serial,undefined);
    }
    const macDevice={os:'macos',build:270300,patch:2603062,model:'Mac17,9',fingerprint:'c'.repeat(64)};
    const sMac=shell(true,'',[json(auth), json([])], 'startup exam_list'+(enabled?' device':''));
    sMac.handshake(true,undefined,bridge,{processMs:100,bridgeMs:10,device:macDevice});
    await tick();
    if (enabled) {
      const macDecoded=JSON.parse(Buffer.from(sMac.grants[0].headers['X-BYOD-Device'],'base64').toString());
      assert.equal(macDecoded.os,'macos');
      assert.equal(macDecoded.build,270300);
      assert.equal(macDecoded.model,'Mac17,9');
    }
  }
});
