import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,randomUUID,randomBytes} from 'node:crypto';
import {socialProviders,socialAuthorizeUrl,verifySocialCode} from '../src/social-provider.mjs';
const env={SUPABASE_URL:'https://fixture.supabase.co',SUPABASE_PUBLISHABLE_KEY:'sb_publishable_fixture',SUPABASE_AUTH_ENABLED:'true',SUPABASE_SOCIAL_PROVIDERS:'github,facebook'};
const verifier=randomBytes(32).toString('base64url');
const id=randomUUID(),email='test@example.invalid',subject='123456';
const json=(x,status=200)=>new Response(JSON.stringify(x),{status,headers:{'Content-Type':'application/json'}});
function fixture(provider,overrides={}){
  const calls=[];
  const user={id,email,email_confirmed_at:'2026-12-01T00:00:00Z',identities:[{provider,identity_data:{sub:subject}}],...overrides.user};
  const f=async(url,options)=>{
    const u=new URL(url);calls.push({url:String(url),options});
    assert.equal(options.redirect,'error');
    if(u.hostname==='fixture.supabase.co'){
      if(u.pathname.endsWith('/token')){
        assert.equal(u.searchParams.get('grant_type'),'pkce');
        assert.deepEqual(JSON.parse(options.body),{auth_code:'code',code_verifier:verifier});
        return json({access_token:'sb_fixture_access',provider_token:'social_fixture_token',...overrides.session});
      }
      if(u.pathname.endsWith('/user')){
        assert.equal(options.headers.Authorization,'Bearer sb_fixture_access');return json(user);
      }
      if(u.pathname.endsWith('/logout'))return new Response(null,{status:204});
    }
    assert.equal(options.headers.Authorization,'Bearer social_fixture_token');
    if(u.hostname==='api.github.com'&&u.pathname==='/user')return json({id:Number(subject),...overrides.github});
    if(u.hostname==='api.github.com'&&u.pathname==='/user/emails')return json(overrides.emails??[{email,verified:true}]);
    if(u.hostname==='graph.facebook.com')return json({id:subject,email,...overrides.facebook});
    throw new Error('Unexpected fixture request');
  };
  return {f,calls};
}
test('only explicitly enabled providers and safe Supabase project are accepted',()=>{
  assert.deepEqual(socialProviders({...env,SUPABASE_SOCIAL_PROVIDERS:'github,evil,facebook'}),['github','facebook']);
  assert.deepEqual(socialProviders({...env,SUPABASE_AUTH_ENABLED:'false'}),[]);
  assert.deepEqual(socialProviders({...env,SUPABASE_URL:'https://attacker.invalid'}),[]);
  const url=new URL(socialAuthorizeUrl('github',verifier,'https://hb-id.vercel.app',env));
  assert.equal(url.origin,env.SUPABASE_URL);
  assert.equal(url.searchParams.get('redirect_to'),'https://hb-id.vercel.app/portal/social/callback');
  assert.equal(url.searchParams.get('code_challenge'),createHash('sha256').update(verifier).digest('base64url'));
  assert.equal(url.searchParams.get('code_challenge_method'),'s256');
  assert.equal(url.searchParams.get('scopes'),'user:email');
  assert.throws(()=>socialAuthorizeUrl('google',verifier,'https://hb-id.vercel.app',env));
});
for(const provider of ['github','facebook'])test(provider+' verifies exact provider identity and matching email, revokes temporary Supabase session',async()=>{
  const {f,calls}=fixture(provider);
  assert.deepEqual(await verifySocialCode(provider,'code',verifier,f,env),{provider,subject,supabaseId:id,email});
  assert.ok(calls.at(-1).url.endsWith('/logout?scope=local'));
  assert.ok(calls.every(c=>!c.url.includes('social_fixture_token')));
});
test('unverified email, wrong provider or subject, anonymous users, and MFA fail closed',async()=>{
  for(const [provider,overrides] of [
    ['github',{emails:[{email,verified:false}]}],['github',{github:{id:456}}],
    ['facebook',{facebook:{email:'other@example.invalid'}}],
    ['github',{user:{identities:[{provider:'facebook',identity_data:{sub:subject}}]}}],
    ['github',{user:{email_confirmed_at:null}}],['github',{user:{is_anonymous:true}}],
    ['github',{user:{factors:[{status:'verified'}]}}],['github',{session:{provider_token:null}}]
  ]){
    const {f,calls}=fixture(provider,overrides);
    await assert.rejects(verifySocialCode(provider,'code',verifier,f,env),/could not be verified/);
    assert.ok(calls.at(-1).url.endsWith('/logout?scope=local'));
  }
});
