'use strict';
const agreement=document.getElementById('agreement');
const next=document.getElementById('agree-next');
if(agreement&&next){
  const update=()=>{next.disabled=!agreement.checked;};
  agreement.addEventListener('change',update);
  update();
}
