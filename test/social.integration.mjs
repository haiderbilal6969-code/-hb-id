import assert from 'node:assert/strict';
import {createHash,randomBytes,randomUUID} from 'node:crypto';

export async function checkSocialIntegration({request,follow,app,db,jar,issuer,ownerPassword}){
  const owner=await db.findByEmail('owner@example.invalid');
  const ownerWallet=await db.getWalletPass(owner.id);
  process.env.SUPABASE_URL='https://fixture.supabase.co';
  process.env.SUPABASE_PUBLISHABLE_KEY='sb_publishable_social_fixture';
  process.env.SUPABASE_AUTH_ENABLED='true';
  delete process.env.SUPABASE_SOCIAL_PROVIDERS;
  jar.clear();
  assert.doesNotMatch((await request('/portal/login')).text,/Continue with GitHub/);
  assert.equal((await request('/portal/social/start/github',{method:'POST',form:{}})).status,503);
  process.env.SUPABASE_SOCIAL_PROVIDERS='github,facebook';
  const email=owner.email,remoteId=randomUUID(),memberRemoteId=randomUUID();
  let active={provider:'github',email,subject:'12345',remoteId},pkce,providerCalls=0;
  const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{'Content-Type':'application/json'}});
  app.locals.socialAuthFetch=async(url,init)=>{
    providerCalls++;
    const u=new URL(url);
    if(u.hostname==='fixture.supabase.co'){
      if(u.pathname.endsWith('/token')){
        const p=JSON.parse(init.body);
        assert.equal(p.auth_code,'fixture-code');
        assert.equal(createHash('sha256').update(p.code_verifier).digest('base64url'),pkce);
        return json({access_token:'fixture-access',provider_token:'fixture-provider',refresh_token:'fixture-refresh'});
      }
      if(u.pathname.endsWith('/user'))return json({id:active.remoteId,email:active.email,email_confirmed_at:new Date().toISOString(),identities:[{provider:active.provider,identity_data:{sub:active.subject}}],user_metadata:{is_admin:true}});
      if(u.pathname.endsWith('/logout'))return new Response(null,{status:204});
    }
    if(u.hostname==='api.github.com'&&u.pathname==='/user')return json({id:Number(active.subject)});
    if(u.hostname==='api.github.com'&&u.pathname==='/user/emails')return json([{email:active.email,verified:true}]);
    if(u.hostname==='graph.facebook.com')return json({id:active.subject,email:active.email});
    throw new Error('Unexpected provider call');
  };
  const clearLimits=()=>db.query('DELETE FROM auth_rate_limits');
  const binding=()=>[...jar.values()].map(v=>v.pair).find(c=>c.startsWith('hb_social='))?.slice('hb_social='.length);
  const destination=r=>new URL(r.text.match(/id="social-provider-link"[^>]+href="([^"]+)"/)?.[1].replaceAll('&amp;','&'));
  async function start(method,base='/portal/social',options={}){
    await clearLimits();
    const r=await request(base+'/start/'+method,{method:'POST',form:{},...options});
    assert.equal(r.status,200);
    assert.match(r.headers.get('content-security-policy'),/form-action 'self'/);
    const u=destination(r);assert.equal(u.origin,process.env.SUPABASE_URL);
    assert.equal(u.searchParams.get('provider'),method);assert.equal(u.searchParams.get('redirect_to'),issuer+'/portal/social/callback');
    pkce=u.searchParams.get('code_challenge');
    const cookie=r.headers.getSetCookie().find(c=>c.startsWith('hb_social=')&&/Max-Age=600/i.test(c));
    assert.match(cookie,/HttpOnly/i);assert.match(cookie,/SameSite=Lax/i);
    return binding();
  }
  const callback=(options={})=>request('/portal/social/callback?code=fixture-code',options);
  const complete=(form={},base='/portal/social')=>request(base+'/complete',{method:'POST',form});
  assert.match((await request('/portal/login')).text,/Continue with GitHub/);
  assert.match((await request('/portal/login')).text,/Continue with Facebook/);
  await clearLimits();
  const cross=await request('/portal/social/start/github',{method:'POST',form:{},browser:false,headers:{Origin:'https://untrusted.invalid'}});
  assert.equal(cross.status,403);
  const pending=await start('github');
  const before=providerCalls;
  assert.equal((await callback({browser:false})).status,400);assert.equal(providerCalls,before);
  const verified=await callback();assert.equal(verified.status,303);assert.equal(verified.headers.get('location'),'/portal/social');
  assert.notEqual(binding(),pending);
  assert.match((await request('/portal/social')).text,/Confirm your existing HB ID password/);
  assert.equal((await complete({password:'wrong password'})).status,400);
  assert.equal((await complete({password:ownerPassword,email:'attacker@example.invalid',is_admin:'false'})).status,303);
  const linked=await db.findByEmail(owner.email);
  assert.equal(linked.id,owner.id);assert.equal(linked.is_admin,true);
  assert.deepEqual(await db.getWalletPass(owner.id),ownerWallet);
  const links=await import('../src/social-auth.mjs');
  assert.deepEqual(await links.listSocialLinks(owner.id),['github']);
  assert.equal((await complete({password:ownerPassword})).status,400);
  await start('github');assert.equal((await callback()).status,303);
  assert.match((await request('/portal/social')).text,/Confirm sign-in/);
  assert.equal((await complete()).status,303);
  assert.equal((await request('/portal')).status,200);
  let security=await request('/portal/security');
  assert.match(security.text,/Disconnect GitHub/);assert.match(security.text,/Connect Facebook/);
  assert.doesNotMatch(security.text,/fixture-access|fixture-provider|fixture-refresh/);
  console.log('PASS: existing member requires private HB ID password to explicitly link GitHub; subsequent login preserves stable role and Wallet');
  // Facebook independent connection via a signed OIDC interaction; no email-only linking.
  active={provider:'facebook',email,subject:'67890',remoteId};
  await clearLimits();
  const created=await db.createClient('Social OIDC Test','https://social-client.example.invalid/callback');
  const verifier=randomBytes(32).toString('base64url');
  const params={client_id:created.clientId,redirect_uri:'https://social-client.example.invalid/callback',response_type:'code',scope:'openid profile email',state:db.rand(16),nonce:db.rand(16),prompt:'login',code_challenge:createHash('sha256').update(verifier).digest('base64url'),code_challenge_method:'S256'};
  let interaction=await follow(await request('/auth?'+new URLSearchParams(params)));
  const base=interaction.text.match(/action="(\/interaction\/[^"]+\/social)\/start\/facebook"/)?.[1];
  assert.ok(base);
  await start('facebook',base);const fb=await callback();assert.equal(fb.status,303);assert.equal(fb.headers.get('location'),base);
  assert.equal((await complete({password:ownerPassword})).status,400,'Interaction proof cannot be used for portal login');
  let result=await complete({password:ownerPassword},base);assert.equal(result.status,303);
  result=await follow(result);
  if(!result.callback){
    const consent=result.text.match(/action="(\/interaction\/[^"]+\/confirm)"/)?.[1];assert.ok(consent);
    result=await follow(await request(consent,{method:'POST',form:{}}));
  }
  assert.ok(result.callback?.searchParams.get('code'));
  const exchange=await request('/token',{method:'POST',browser:false,headers:{Authorization:'Basic '+Buffer.from(created.clientId+':'+created.secret).toString('base64')},form:{grant_type:'authorization_code',redirect_uri:params.redirect_uri,code:result.callback.searchParams.get('code'),code_verifier:verifier}});
  assert.equal(exchange.status,200);
  const claims=JSON.parse(Buffer.from(JSON.parse(exchange.text).id_token.split('.')[1],'base64url'));
  assert.equal(claims.sub,owner.id);assert.equal(claims.iss,issuer);
  assert.deepEqual(await links.listSocialLinks(owner.id),['facebook','github']);
  console.log('PASS: Facebook has a separate explicit link and completes ordinary OIDC consent with the unchanged issuer and subject');
  // New member, forged privileges ignored.
  active={provider:'github',email:'social-member@example.invalid',subject:'99999',remoteId:memberRemoteId};
  await start('github');assert.equal((await callback()).status,303);
  const password=randomBytes(24).toString('base64url');
  assert.equal((await complete({name:'Social Member',password,confirm:password,is_admin:'true',email})).status,303);
  const member=await db.findByEmail(active.email);assert.equal(member.is_admin,false);assert.equal((await request('/portal/apps')).status,403);
  active={provider:'facebook',email:'changed@example.invalid',subject:'88888',remoteId:memberRemoteId};
  await start('facebook');assert.equal((await callback()).status,303);
  assert.equal((await complete({name:'Duplicate',password,confirm:password})).status,400);
  assert.equal(await db.findByEmail(active.email),null,'A changed provider email cannot create a duplicate HB ID for an already linked Supabase identity');
  active={provider:'github',email:'social-member@example.invalid',subject:'99999',remoteId:memberRemoteId};
  await start('github');const expired=binding();
  await db.query("UPDATE email_auth_challenges SET expires_at=NOW()-interval '1 second' WHERE token_hash=$1",[db.digest(expired)]);
  const calls=providerCalls;assert.equal((await callback()).status,400);assert.equal(providerCalls,calls);
  // Logged-in link action is CSRF protected and bound to the same account,
  // rejecting an accidentally selected different provider email.
  security=await request('/portal/security');
  const csrf=security.text.match(/name="_csrf" value="([^"]+)"/)?.[1];assert.ok(csrf);
  await clearLimits();
  assert.equal((await request('/portal/social/link/facebook',{method:'POST',form:{}})).status,403);
  const linkStart=await request('/portal/social/link/facebook',{method:'POST',form:{_csrf:csrf}});
  assert.equal(linkStart.status,200);pkce=destination(linkStart).searchParams.get('code_challenge');
  active={provider:'facebook',email,subject:'67890',remoteId};assert.equal((await callback()).status,400);
  assert.deepEqual(await links.listSocialLinks(member.id),['github']);
  // Unlinking revokes portal sessions, invalidates outstanding verified proof.
  active={provider:'github',email,subject:'12345',remoteId};
  await start('github');assert.equal((await callback()).status,303);assert.equal((await complete()).status,303);
  security=await request('/portal/security');const ownerCsrf=security.text.match(/name="_csrf" value="([^"]+)"/)?.[1];assert.ok(ownerCsrf);
  await start('github');assert.equal((await callback()).status,303);
  assert.equal((await request('/portal/social/unlink',{method:'POST',form:{_csrf:ownerCsrf,provider:'github',current_password:ownerPassword}})).status,303);
  assert.deepEqual(await links.listSocialLinks(owner.id),['facebook']);assert.equal((await complete()).status,400);
  const recover=await import('../src/enrollment.mjs');
  const recovery=await recover.issueEmailResetToken(owner.id);assert.equal(await db.resetPasswordWithToken(recovery,ownerPassword),true);
  assert.deepEqual(await links.listSocialLinks(owner.id),[]);
  console.log('PASS: social signup remains member-only, callback expiry and CSRF fail closed, unlink/reset revoke links and sessions');
  delete process.env.SUPABASE_URL;delete process.env.SUPABASE_PUBLISHABLE_KEY;delete process.env.SUPABASE_AUTH_ENABLED;delete process.env.SUPABASE_SOCIAL_PROVIDERS;
}
