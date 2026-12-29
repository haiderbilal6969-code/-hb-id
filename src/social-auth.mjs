import {randomUUID} from 'node:crypto';
import {pool,query,rand,digest,hashPassword,verifyPassword,findByEmail,recordSecurityEvent} from './db.mjs';
import {auth,formField,esc as e} from './ui.mjs';
import {SOCIAL_NAMES,socialProviders,socialAuthorizeUrl,verifySocialCode} from './social-provider.mjs';

const validToken=t=>typeof t==='string'&&/^[A-Za-z0-9_-]{43}$/.test(t);
const validProvider=p=>typeof p==='string'&&Object.hasOwn(SOCIAL_NAMES,p);
const validUid=uid=>uid===null||typeof uid==='string'&&/^[A-Za-z0-9_-]{1,200}$/.test(uid);
const context=req=>req.params.uid||null;
const routeBase=uid=>uid?'/interaction/'+uid+'/social':'/portal/social';
const backLink=uid=>uid?'/interaction/'+uid:'/portal/login';

async function put(stage,payload){
  const token=rand(32);
  await query('DELETE FROM email_auth_challenges WHERE expires_at<NOW()');
  await query("INSERT INTO email_auth_challenges(token_hash,stage,payload,expires_at) VALUES($1,$2,$3::jsonb,NOW()+interval '10 minutes')",[digest(token),stage,JSON.stringify(payload)]);
  return token;
}
async function get(token,stage){
  if(!validToken(token))return null;
  return (await query('SELECT payload FROM email_auth_challenges WHERE token_hash=$1 AND stage=$2 AND expires_at>NOW() AND attempts<5',[digest(token),stage])).rows[0]?.payload||null;
}
async function remove(token){
  if(validToken(token))await query("DELETE FROM email_auth_challenges WHERE token_hash=$1 AND stage IN ('social_pending','social_verified')",[digest(token)]);
}
export async function listSocialLinks(userId){
  return (await query('SELECT provider FROM social_auth_links WHERE user_id=$1 ORDER BY provider',[userId])).rows.map(r=>r.provider);
}

export async function completeSocialAccount(token,uid,{name,password,confirm}={}){
  const snapshot=await get(token,'social_verified');
  if(!snapshot||snapshot.uid!==uid||!socialProviders().includes(snapshot.provider))return null;
  const client=await pool.connect();
  try{
    await client.query('BEGIN');
    // Same account-before-assertion locking order as password recovery.
    const found=(await client.query('SELECT * FROM users WHERE email=$1 FOR UPDATE',[snapshot.email])).rows[0];
    const challenge=(await client.query(`UPDATE email_auth_challenges SET attempts=attempts+1
      WHERE token_hash=$1 AND stage='social_verified' AND expires_at>NOW() AND attempts<5 RETURNING payload`,[digest(token)])).rows[0]?.payload;
    const fail=async()=>{await client.query('COMMIT');return null;};
    if(!challenge||challenge.uid!==uid||challenge.provider!==snapshot.provider||
      (challenge.userId?(found?.id!==challenge.userId||found.auth_version!==challenge.version):Boolean(found)))return await fail();
    // A changed email is not a license to open a second local identity for
    // a Supabase user already associated with another HB ID.
    const remoteOwners=(await client.query(`SELECT id AS user_id FROM users WHERE supabase_user_id=$1
      UNION SELECT user_id FROM social_auth_links WHERE supabase_user_id=$1`,[challenge.supabaseId])).rows;
    if(remoteOwners.some(link=>link.user_id!==found?.id))return await fail();
    const linked=(await client.query('SELECT * FROM social_auth_links WHERE provider=$1 AND subject=$2',[challenge.provider,challenge.subject])).rows[0];
    if(linked&&(linked.user_id!==found?.id||linked.supabase_user_id!==challenge.supabaseId))return await fail();
    let account=found,created=false;
    if(!linked){
      if(found){
        // Explicit local password proof even if Supabase already linked emails.
        if(!await verifyPassword(password,found.password_hash))return await fail();
        if((await client.query('SELECT 1 FROM social_auth_links WHERE user_id=$1 AND provider=$2',[found.id,challenge.provider])).rowCount)return await fail();
      }else{
        // Provider email was validated by Supabase and the provider API. New
        // accounts are always members regardless of remote/browser metadata.
        if(typeof name!=='string'||name.trim().length<2||name.trim().length>100||typeof password!=='string'||
          password.length<14||password.length>200||password!==confirm)return await fail();
        account=(await client.query('INSERT INTO users(id,name,email,password_hash,email_verified,is_admin) VALUES($1,$2,$3,$4,true,false) RETURNING *',
          [randomUUID(),name.trim(),challenge.email,await hashPassword(password)])).rows[0];
      }
      await client.query('INSERT INTO social_auth_links(provider,subject,supabase_user_id,user_id) VALUES($1,$2,$3,$4)',
        [challenge.provider,challenge.subject,challenge.supabaseId,account.id]);
      created=true;
    }
    await client.query("DELETE FROM email_auth_challenges WHERE token_hash=$1 AND stage='social_verified'",[digest(token)]);
    await client.query('COMMIT');
    return {account,created,socialCredential:{provider:challenge.provider,subject:challenge.subject,supabaseId:challenge.supabaseId}};
  }catch(err){await client.query('ROLLBACK');if(err.code==='23505')return null;throw err;}finally{client.release();}
}
export async function unlinkSocialAccount(userId,provider,password){
  if(!validProvider(provider))return false;
  const client=await pool.connect();
  try{
    await client.query('BEGIN');
    const user=(await client.query('SELECT * FROM users WHERE id=$1 FOR UPDATE',[userId])).rows[0];
    if(!user||!await verifyPassword(password,user.password_hash)){await client.query('ROLLBACK');return false;}
    const removed=await client.query('DELETE FROM social_auth_links WHERE user_id=$1 AND provider=$2',[userId,provider]);
    if(!removed.rowCount){await client.query('ROLLBACK');return false;}
    await client.query('UPDATE users SET auth_version=auth_version+1 WHERE id=$1',[userId]);
    await client.query("DELETE FROM email_auth_challenges WHERE stage='social_verified' AND payload->>'userId'=$1",[String(userId)]);
    await client.query('DELETE FROM dashboard_sessions WHERE user_id=$1',[userId]);
    await client.query('COMMIT');return true;
  }catch(err){await client.query('ROLLBACK');throw err;}finally{client.release();}
}
function page(uid,pending=null,linked=false,error=''){
  const base=routeBase(uid),back=backLink(uid);
  const links=`<p class="hint"><a class="help-link" href="${e(back)}">← Back to sign in</a></p>`;
  if(!pending)return auth('Social sign-in','Start again from HB ID.',links,{error});
  const provider=SOCIAL_NAMES[pending.provider],existing=Boolean(pending.userId);
  const fields=linked?'':`${existing?'':formField('Display name','name','text',{autocomplete:'name'})}${formField(existing?'Current HB ID password':'HB ID backup password','password','password',{autocomplete:existing?'current-password':'new-password',minlength:existing?undefined:14})}${existing?'':formField('Confirm backup password','confirm','password',{autocomplete:'new-password',minlength:14})}`;
  return auth(linked?'Confirm sign-in':existing?'Connect your HB ID':'Create your HB ID',
    linked?`Continue using your linked ${provider} account.`:existing?`Confirm your existing HB ID password once to link ${provider} without changing your account.`:`Your ${provider} email was verified. Choose a name and unique HB ID backup password.`,
    `<p class="hint">${e(pending.email)}</p><form method="post" action="${e(base)}/complete">${fields}<button class="button full" type="submit">${linked?'Continue':existing?'Link '+e(provider):'Create HB ID'} →</button></form>${links}`,{error});
}
export function installSocialAuthRoutes(app,{issuerUrl,originGuard,rateLimit,clearRateLimit,cookies,provider,finishPortalLogin,requirePortal,csrfGuard,clearPortalCookie}){
  const secure=issuerUrl.protocol==='https:',cookieName=secure?'__Host-hb_social':'hb_social';
  const options={httpOnly:true,secure,sameSite:'lax',path:'/',maxAge:600000};
  const token=req=>cookies(req)[cookieName];
  const clear=res=>res.clearCookie(cookieName,{httpOnly:true,secure,sameSite:'lax',path:'/'});
  const show=(res,uid,pending=null,linked=false,error='',status=200)=>res.status(status).type('html').send(page(uid,pending,linked,error));
  const fail=(res,uid=null)=>show(res,uid,null,false,'This sign-in could not be verified. Start again or use your password or passkey.',400);
  async function checkInteraction(req,res,next){
    if(!validUid(context(req)))return fail(res);
    if(req.params.uid)try{
      const details=await provider.interactionDetails(req,res);
      if(details.uid!==req.params.uid||details.prompt.name!=='login')return fail(res);
    }catch{return fail(res);}
    next();
  }
  const start=async(req,res,linkAccount=null)=>{
    const method=req.params.method;
    if(!socialProviders().includes(method))return show(res,context(req),null,false,'This provider is not enabled. Use another HB ID sign-in method.',503);
    await remove(token(req));clear(res);
    const verifier=rand(32);
    const pending=await put('social_pending',{provider:method,verifier,uid:context(req),
      linkUserId:linkAccount?.id||null,linkVersion:linkAccount?.auth_version??null});
    res.cookie(cookieName,pending,options);
    // Render a same-origin document before navigating to the external provider.
    // A direct cross-origin redirect from a form POST can violate form-action
    // 'self' on Chromium. Keep the existing CSP instead of weakening it.
    const destination=socialAuthorizeUrl(method,verifier,issuerUrl.origin);
    res.type('html').send(auth('Continue with '+SOCIAL_NAMES[method],
      'You will sign in on the provider’s secure website. Do not enter its password on HB ID.',
      `<a id="social-provider-link" class="button full" href="${e(destination)}" rel="noreferrer">Continue to ${e(SOCIAL_NAMES[method])} →</a><script src="/social-redirect.js" defer></script><p class="hint"><a class="help-link" href="${e(backLink(context(req)))}">← Cancel</a></p>`));
  };
  app.post('/portal/social/link/:method',originGuard,requirePortal,csrfGuard,rateLimit,async(req,res)=>{
    const account=await findByEmail(req.portalSession.email);
    if(!account||account.id!==req.portalSession.id)return fail(res);
    await start(req,res,account);
  });
  for(const route of ['/portal/social','/interaction/:uid/social']){
    app.post(route+'/start/:method',originGuard,rateLimit,checkInteraction,(req,res)=>start(req,res));
    app.get(route,checkInteraction,async(req,res)=>{
      const pending=await get(token(req),'social_verified');
      if(!pending||pending.uid!==context(req)||!socialProviders().includes(pending.provider))return fail(res,context(req));
      const linked=(await query('SELECT 1 FROM social_auth_links WHERE user_id=$1 AND provider=$2 AND subject=$3 AND supabase_user_id=$4',
        [pending.userId,pending.provider,pending.subject,pending.supabaseId])).rowCount>0;
      show(res,context(req),pending,linked);
    });
    app.post(route+'/complete',originGuard,rateLimit,checkInteraction,async(req,res)=>{
      const result=await completeSocialAccount(token(req),context(req),req.body);
      if(!result){
        const pending=await get(token(req),'social_verified');
        if(!pending||pending.uid!==context(req))return fail(res,context(req));
        return show(res,context(req),pending,false,'Confirm the correct password, or start over if your account changed.',400);
      }
      const {account,created,socialCredential}=result;
      if(!await finishPortalLogin(req,res,account.id,{passwordHash:account.password_hash,authVersion:account.auth_version,socialCredential}))return fail(res,context(req));
      clear(res);await clearRateLimit(req);
      if(created)await recordSecurityEvent(account.id,'social_linked');
      await recordSecurityEvent(account.id,'social_sign_in');
      if(req.params.uid)return provider.interactionFinished(req,res,{login:{accountId:String(account.id),amr:['federated']}},{mergeWithLastSubmission:false});
      res.redirect(303,'/portal');
    });
  }
  app.get('/portal/social/callback',rateLimit,async(req,res)=>{
    const t=token(req);
    if(!validToken(t))return fail(res);
    // Atomically consume the one-use pending assertion before exchanging code.
    const pending=(await query("DELETE FROM email_auth_challenges WHERE token_hash=$1 AND stage='social_pending' AND expires_at>NOW() RETURNING payload",[digest(t)])).rows[0]?.payload;
    clear(res);
    if(!pending||!validUid(pending.uid)||!socialProviders().includes(pending.provider)||typeof req.query.code!=='string'||req.query.error)return fail(res);
    let proof;
    try{proof=await verifySocialCode(pending.provider,req.query.code,pending.verifier,app.locals.socialAuthFetch);}catch{return fail(res,pending.uid);}
    const account=await findByEmail(proof.email);
    if(pending.linkUserId&&(account?.id!==pending.linkUserId||account.auth_version!==pending.linkVersion))return fail(res,pending.uid);
    const linked=(await query('SELECT user_id,supabase_user_id FROM social_auth_links WHERE provider=$1 AND subject=$2',[proof.provider,proof.subject])).rows[0];
    if(linked&&(linked.user_id!==account?.id||linked.supabase_user_id!==proof.supabaseId))return fail(res,pending.uid);
    const next=await put('social_verified',{...proof,uid:pending.uid,userId:account?.id||null,version:account?.auth_version??null});
    res.cookie(cookieName,next,options);res.redirect(303,routeBase(pending.uid));
  });
  app.post('/portal/social/unlink',originGuard,requirePortal,csrfGuard,rateLimit,async(req,res)=>{
    if(!await unlinkSocialAccount(req.portalSession.id,req.body.provider,req.body.current_password))return res.redirect(303,'/portal/security?result=password-incorrect');
    clear(res);clearPortalCookie(res);await recordSecurityEvent(req.portalSession.id,'social_removed');
    res.redirect(303,'/portal/login');
  });
}
