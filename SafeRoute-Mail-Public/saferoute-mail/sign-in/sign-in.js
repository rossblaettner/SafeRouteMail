'use strict';
const form=document.getElementById('login'),button=document.getElementById('submit'),password=document.getElementById('password'),result=document.getElementById('result');
const target=new URL('../../saferoute-admin/quick.cgi',location.href);
if(location.protocol!=='https:'){button.disabled=true;result.textContent='Open this page over HTTPS to sign in.'}
form.addEventListener('submit',e=>{
  e.preventDefault();if(location.protocol!=='https:'||button.disabled)return;
  button.disabled=true;result.textContent='Checking access…';
  const request=new XMLHttpRequest();
  // Explicit XHR credentials let the browser answer the existing Basic challenge and reuse its auth cache.
  // The login request goes to the existing same-origin protected CGI.
  request.open('GET',target+'?action=auth',true,document.getElementById('username').value,password.value);
  password.value='';request.timeout=15000;request.responseType='json';
  request.onload=()=>{
    if(request.status===200&&new URL(request.responseURL).origin===location.origin&&request.response?.authenticated===true){location.replace(target);return}
    result.textContent='Sign-in was unsuccessful. Check your Directory Privacy username and password.';button.disabled=false;
  };
  request.onerror=request.ontimeout=()=>{result.textContent='The authentication endpoint could not be reached.';button.disabled=false};
  request.send();
});
