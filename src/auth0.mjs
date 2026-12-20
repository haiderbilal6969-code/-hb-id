import {randomBytes,createHash} from 'node:crypto';

const random=()=>randomBytes(32).toString('base64url');
const callback='/portal/auth0/callback';

export function installAuth0(app,{issuer,cookies,rateLimit,finishPortalLogin,recordSecurityEvent},
  env=process.env,request=fetch){
  const {AUTH0_DOMAIN:domain,AUTH0_CLIENT_ID:client_id,AUTH0_CLIENT_SECRET:client_secret}=env;
  if(env.AUTH0_ENABLED!=='true'||!client_id||!client_secret||
    !/^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.auth0\.com$/.test(domain))return false;
  let links;
  try{links=JSON.parse(env.AUTH0_ACCOUNT_LINKS);}
  catch{return false;}
  const base='https://'+domain;
  if(!links||Array.isArray(links)||typeof links!=='object'||!Object.keys(links).length||
    !Object.entries(links).every(([key,id])=>key.startsWith(base+'/')&&key.length>base.length+1&&
      typeof id==='string'&&/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i.test(id)))return false;
  const redirect_uri=issuer+callback;
  const secure=issuer.startsWith('https:');
  const name=(secure?'__Host-':'')+'hb_auth0';
  const options={path:'/',secure,httpOnly:true,sameSite:'lax'};
  async function json(path,init){
    const result=await request(base+path,{...init,redirect:'error',signal:AbortSignal.timeout(8000)});
    if(!result.ok)throw Error('Auth0 unavailable');
    return result.json();
  }
  app.get('/portal/auth0/start',rateLimit,(req,res)=>{
    const state=random(), verifier=random();
    res.cookie(name,[Date.now(),state,verifier].join('.'),{...options,maxAge:300000});
    const params=new URLSearchParams({client_id,redirect_uri,response_type:'code',scope:'openid',
      state,code_challenge_method:'S256',code_challenge:createHash('sha256').update(verifier).digest('base64url')});
    res.redirect(303,base+'/authorize?'+params);
  });
  app.get(callback,rateLimit,async(req,res)=>{
    res.set('Referrer-Policy','no-referrer');
    const fail=()=>res.status(401).send('Auth0 sign-in failed. <a href="/portal/login">Return to HB ID</a>');
    const [time,state,code_verifier]=(cookies(req)[name]||'').split('.');
    res.clearCookie(name,options);
    const age=Date.now()-Number(time);
    const {code}=req.query;
    if(!(age>=0&&age<300000)||!state||state!==req.query.state||!code_verifier||
      req.query.error||typeof code!=='string'||!code)return fail();
    try{
      const token=await json('/oauth/token',{method:'POST',body:new URLSearchParams({
        grant_type:'authorization_code',client_id,client_secret,redirect_uri,code,code_verifier})});
      if(typeof token.access_token!=='string'||!token.access_token)return fail();
      // Resolve identity only through the pinned tenant's authenticated UserInfo endpoint.
      const {sub}=await json('/userinfo',{headers:{Authorization:'Bearer '+token.access_token}});
      if(typeof sub!=='string'||!Object.hasOwn(links,base+'/'+sub))return fail();
      const id=links[base+'/'+sub];
      if(!await finishPortalLogin(req,res,id))return fail();
      await recordSecurityEvent(id,'auth0_sign_in').catch(()=>console.warn('Auth0 audit unavailable'));
      return res.redirect(303,'/portal');
    }catch{return fail();}
  });
  return true;
}
