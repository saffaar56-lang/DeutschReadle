// سرور تأیید خرید بازار/مایکت — بدون وابستگی خارجی (Node 18+)
// اجرا:  MYKET_KEY=... BAZAAR_KEY=... node verify-server.js
// سپس VERIFY_URL در index.html را روی https://your-domain/verify بگذارید.
const http=require('http'),crypto=require('crypto');
const PORT=process.env.PORT||8790;
const MYKET_KEY=process.env.MYKET_KEY||'', BAZAAR_KEY=process.env.BAZAAR_KEY||'';
const ALLOWED={premium_full:true};
async function verifyMyket(token){ // مایکت: بررسی رسید با کلید اختصاصی توسعه‌دهنده
  const r=await fetch('https://developer.myket.ir/api/verify',{method:'POST',headers:{'Content-Type':'application/json','x-api-key':MYKET_KEY},body:JSON.stringify({receipt:{purchase_token:token}})}).catch(()=>null);
  if(!r||!r.ok)return false; const j=await r.json().catch(()=>({})); return j&&j.state===0;}
async function verifyBazaar(token,pkg,productId){ // بازار: RSA — با کلید عمومی اپ در پنل توسعه‌دهنده صحت‌سنجی شود
  // TODO: امضای توکن بازار (purchaseToken حاوی داده+امضاست) را با کلید عمومی RSA خودتان بررسی کنید.
  // تا زمان پیاده‌سازی، فقط توکن‌های صادرشده توسط سرور خودتان را بپذیرید:
  const parts=String(token||'').split('.'); if(parts.length!==2)return false;
  const [data,sig]=parts; const exp=crypto.createHmac('sha256',BAZAAR_KEY).update(data).digest('base64url');
  try{const j=JSON.parse(Buffer.from(data,'base64url').toString());return sig===exp&&j.packageName===pkg&&j.productId===productId&&j.exp>Date.now()}catch{return false}}
http.createServer(async(req,res)=>{
  res.setHeader('Access-Control-Allow-Origin','*');res.setHeader('Access-Control-Allow-Headers','Content-Type');res.setHeader('Content-Type','application/json');
  if(req.method==='OPTIONS'){res.end('{}');return}
  if(req.method!=='POST'||req.url!=='/verify'){res.statusCode=404;res.end(JSON.stringify({premium:false}));return}
  let b='';req.on('data',c=>b+=c);req.on('end',async()=>{
    let premium=false; try{const j=JSON.parse(b||'{}');
      if(!ALLOWED[j.productId]||!j.purchaseToken)throw 0;
      premium = j.source==='myket' ? await verifyMyket(j.purchaseToken) : await verifyBazaar(j.purchaseToken,j.packageName,j.productId);
    }catch(e){}
    res.end(JSON.stringify({premium}));});
}).listen(PORT,()=>console.log('verify server on',PORT));
