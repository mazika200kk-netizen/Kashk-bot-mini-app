const express = require('express');
const crypto = require('crypto');
const path = require('path');

const app = express();
app.use(express.json({ limit: '32kb' }));
app.use(express.static(path.join(__dirname, 'public')));

const BOT_TOKEN = process.env.BOT_TOKEN;
const CHANNEL = process.env.CHANNEL_USERNAME || '@KashkBotNews';
const PORT = process.env.PORT || 3000;

function verifyInitData(initData) {
  if (!BOT_TOKEN || !initData) return null;
  const params = new URLSearchParams(initData);
  const hash = params.get('hash');
  if (!hash) return null;
  params.delete('hash');
  const authDate = Number(params.get('auth_date'));
  if (!authDate || Math.abs(Date.now()/1000 - authDate) > 86400) return null;

  const dataCheckString = [...params.entries()]
    .sort(([a],[b]) => a.localeCompare(b))
    .map(([key,value]) => `${key}=${value}`)
    .join('\n');

  const secretKey = crypto.createHmac('sha256', 'WebAppData').update(BOT_TOKEN).digest();
  const calculated = crypto.createHmac('sha256', secretKey).update(dataCheckString).digest('hex');
  const a = Buffer.from(calculated, 'hex');
  const b = Buffer.from(hash, 'hex');
  if (a.length !== b.length || !crypto.timingSafeEqual(a,b)) return null;

  try { return JSON.parse(params.get('user') || 'null'); } catch { return null; }
}

app.post('/api/check', async (req, res) => {
  const user = verifyInitData(req.body?.initData);
  if (!user?.id) return res.status(401).json({ ok:false, message:'تعذر التأكد من بيانات تليجرام. افتح التطبيق من البوت وجرب تاني.' });
  if (!BOT_TOKEN) return res.status(500).json({ ok:false, message:'إعدادات الخادم غير مكتملة.' });

  try {
    const url = `https://api.telegram.org/bot${BOT_TOKEN}/getChatMember`;
    const response = await fetch(url, {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({chat_id:CHANNEL, user_id:user.id})
    });
    const result = await response.json();
    if (!result.ok) return res.status(502).json({ ok:false, message:'البوت مش قادر يتحقق من القناة. تأكد إنه مسؤول في القناة وأن اسم القناة صحيح.' });

    const member = result.result;
    const joined = ['creator','administrator','member'].includes(member.status) ||
      (member.status === 'restricted' && member.is_member === true);
    return res.json({ ok:joined, message:joined ? 'تم التحقق من اشتراكك.' : 'لسه مش مشترك في القناة. اشترك الأول ثم جرّب تاني.' });
  } catch {
    return res.status(502).json({ ok:false, message:'حصل خطأ في الاتصال بتليجرام. حاول مرة أخرى.' });
  }
});

app.get('/health', (_req,res) => res.send('ok'));
app.listen(PORT, () => console.log(`Kashk Mini App running on ${PORT}`));
