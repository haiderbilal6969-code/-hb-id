// Navigate only from the server-rendered, fixed Supabase authorization link.
// The visible link remains usable when JS is disabled.
const link=document.getElementById('social-provider-link');
if(link){
  try{
    const url=new URL(link.href);
    if(url.protocol==='https:'&&url.hostname.endsWith('.supabase.co')&&url.pathname==='/auth/v1/authorize'&&!url.username&&!url.password)
      window.location.assign(url.href);
  }catch{/* The user can return to sign-in. */}
}
