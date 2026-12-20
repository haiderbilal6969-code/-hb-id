import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {installAuth0} from '../src/auth0.mjs';

const issuer='https://hb-id.example',base='https://example.auth0.com';
const id='abcdef00-0000-0000-0000-000000000001';
const env={AUTH0_ENABLED:'true',AUTH0_DOMAIN:'example.auth0.com',AUTH0_CLIENT_ID:'test',
  AUTH0_CLIENT_SECRET:'fixture',AUTH0_ACCOUNT_LINKS:JSON.stringify({[base+'/fixture']:id})};

test('disabled or invalid settings register no routes',()=>{
  for(const config of [{},{...env,AUTH0_DOMAIN:'invalid'},{...env,AUTH0_ACCOUNT_LINKS:'{}'}])
    assert.equal(installAuth0({}, {issuer},config),false);
});
for(const scenario of ['success','state mismatch','expired','denied','unlinked','exchange failed','session refused']){
  test(scenario,async()=>{
    const routes={},jar={},calls=[],events=[];
    let location,status,session;
    const res={cookie(k,v,o){assert.ok(o.secure&&o.httpOnly);jar[k]=v},
      clearCookie(k){delete jar[k]},set(){},redirect(s,url){location=url;status=s},
      status(s){status=s;return this},send(){}};
    const app={get(path,limit,fn){routes[path]=fn}};
    installAuth0(app,{issuer,cookies:()=>jar,finishPortalLogin:async(req,res,user)=>{
      if(scenario==='session refused')return false;
      session=user;return true;
    },recordSecurityEvent:async(...args)=>events.push(args)},env,async(url,init)=>{
      calls.push({url,...init});
      return Response.json(url.endsWith('/userinfo')?{sub:scenario==='unlinked'?'other':'fixture'}:
        {access_token:'fixture'},{status:scenario==='exchange failed'?400:200});
    });
    routes['/portal/auth0/start']({},res);
    const auth=new URL(location),p=auth.searchParams;
    assert.equal(auth.origin,base);
    assert.equal(p.get('redirect_uri'),issuer+'/portal/auth0/callback');
    assert.equal(p.has('client_secret'),false);
    const query={code:'code',state:p.get('state')};
    if(scenario==='state mismatch')query.state='wrong';
    if(scenario==='denied')query.error='access_denied';
    if(scenario==='expired')jar['__Host-hb_auth0']=jar['__Host-hb_auth0'].replace(/^\d+/,'1');
    await routes['/portal/auth0/callback']({query},res);
    assert.deepEqual(jar,{});
    if(scenario==='success'){
      assert.equal(status,303);assert.equal(location,'/portal');assert.equal(session,id);
      assert.deepEqual(events,[[id,'auth0_sign_in']]);
      assert.equal(calls[0].url,base+'/oauth/token');
      assert.equal(createHash('sha256').update(calls[0].body.get('code_verifier')).digest('base64url'),p.get('code_challenge'));
      assert.equal(calls[1].headers.Authorization,'Bearer fixture');
      await routes['/portal/auth0/callback']({query},res);
      assert.equal(status,401);assert.equal(calls.length,2);
    }else{
      assert.equal(status,401);assert.equal(session,undefined);assert.deepEqual(events,[]);
      if(['denied','expired','state mismatch'].includes(scenario))assert.equal(calls.length,0);
    }
  });
}
