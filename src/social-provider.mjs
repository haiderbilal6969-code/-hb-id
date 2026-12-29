import {createHash} from 'node:crypto';
import {supabaseSettings} from './supabase-auth.mjs';

export const SOCIAL_NAMES=Object.freeze({github:'GitHub',facebook:'Facebook'});
const allowed=provider=>Object.hasOwn(SOCIAL_NAMES,provider);
const uuid=/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i;
const verifierPattern=/^[A-Za-z0-9_-]{43}$/;
const normalizeEmail=value=>typeof value==='string'&&value.length<=320&&/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)?value.trim().toLowerCase():null;
export function socialProviders(env=process.env){
  if(!supabaseSettings(env).ready)return [];
  const configured=String(env.SUPABASE_SOCIAL_PROVIDERS||'').split(',').map(s=>s.trim());
  return Object.keys(SOCIAL_NAMES).filter(p=>configured.includes(p));
}
export function socialAuthorizeUrl(provider,verifier,issuer,env=process.env){
  const settings=supabaseSettings(env);
  if(!socialProviders(env).includes(provider)||!verifierPattern.test(verifier))throw new Error('Social sign-in unavailable');
  // The exact, constant HB ID callback is allowlisted. Supabase handles
  // upstream OAuth state; the local one-use browser cookie binds the verifier.
  const callback=new URL('/portal/social/callback',issuer);
  const authorize=new URL('/auth/v1/authorize',settings.url);
  authorize.search=new URLSearchParams({provider,redirect_to:callback.href,
    code_challenge:createHash('sha256').update(verifier).digest('base64url'),code_challenge_method:'s256',
    scopes:provider==='github'?'user:email':'email,public_profile'});
  return authorize.href;
}
async function json(fetchImpl,url,{headers={},...options}={}){
  const r=await fetchImpl(url,{...options,headers:{Accept:'application/json',...headers},redirect:'error',signal:AbortSignal.timeout(8000)});
  if(!r.ok)throw new Error('Social provider request failed');
  return r.json();
}
/**
 * Do not equate a Supabase user's email or a linked identity list with proof of
 * which social provider authenticated. Verify the provider token itself against
 * that provider's official user endpoint, then match the exact identity.
 */
export async function verifySocialCode(provider,code,verifier,fetchImpl=fetch,env=process.env){
  if(!socialProviders(env).includes(provider)||!allowed(provider)||typeof code!=='string'||code.length<1||
     code.length>2048||!verifierPattern.test(verifier))throw new Error('Social sign-in unavailable');
  const {url,key}=supabaseSettings(env);
  const authHeaders={apikey:key,'Content-Type':'application/json'};
  let token;
  try{
    const session=await json(fetchImpl,url+'/auth/v1/token?grant_type=pkce',{method:'POST',headers:authHeaders,
      body:JSON.stringify({auth_code:code,code_verifier:verifier})});
    token=session.access_token;
    if(typeof token!=='string'||!token||typeof session.provider_token!=='string'||!session.provider_token)throw new Error();
    const user=await json(fetchImpl,url+'/auth/v1/user',{headers:{apikey:key,Authorization:'Bearer '+token}});
    const email=normalizeEmail(user.email);
    if(typeof user.id!=='string'||!uuid.test(user.id)||!user.email_confirmed_at||user.is_anonymous||!email||
       user.factors?.some(f=>f.status==='verified'))throw new Error();
    const providerHeaders={Authorization:'Bearer '+session.provider_token,'User-Agent':'HB-ID-social-login'};
    let subject;
    if(provider==='github'){
      const github=await json(fetchImpl,'https://api.github.com/user',{headers:providerHeaders});
      const emails=await json(fetchImpl,'https://api.github.com/user/emails',{headers:providerHeaders});
      if(!Array.isArray(emails)||!emails.some(v=>v.verified===true&&normalizeEmail(v.email)===email))throw new Error();
      subject=String(github.id??'');
    }else{
      const fb=await json(fetchImpl,'https://graph.facebook.com/me?fields=id,email',{headers:providerHeaders});
      if(normalizeEmail(fb.email)!==email)throw new Error();
      subject=String(fb.id??'');
    }
    if(!/^[0-9]{1,40}$/.test(subject))throw new Error();
    const identity=Array.isArray(user.identities)&&user.identities.find(i=>i.provider===provider&&
      [i.provider_id,i.identity_data?.sub,i.identity_data?.provider_id].some(v=>String(v??'')===subject));
    if(!identity)throw new Error();
    // Only the stable, server-verified identity is retained. No social tokens.
    return {provider,subject,supabaseId:user.id.toLowerCase(),email};
  }catch{throw new Error('Social sign-in could not be verified');}
  finally{
    if(token)try{await fetchImpl(url+'/auth/v1/logout?scope=local',{method:'POST',headers:{apikey:key,Authorization:'Bearer '+token},redirect:'error',signal:AbortSignal.timeout(8000)});}catch{}
  }
}
