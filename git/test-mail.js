require('dotenv').config({ path: '/home/puzzlejo/quiz.artesjewelry.ro/.env' });
console.log('HOST:', process.env.MAIL_HOST);
console.log('USER:', process.env.MAIL_USER);
console.log('PASS set:', !!process.env.MAIL_PASS);
const nm = require('nodemailer');
const t = nm.createTransport({
  host: process.env.MAIL_HOST,
  port: parseInt(process.env.MAIL_PORT||'465'),
  secure: true,
  auth: { user: process.env.MAIL_USER, pass: process.env.MAIL_PASS },
  tls: { rejectUnauthorized: false }
});
t.verify((err) => {
  if(err) { console.log('SMTP Error:', err.message); }
  else {
    console.log('SMTP OK! Trimit email...');
    t.sendMail({ from: process.env.MAIL_USER, to: process.env.MAIL_USER, subject: 'Test Quiz', text: 'Merge!' },
      (e,i) => console.log(e ? 'Send error: '+e.message : 'Trimis! ID: '+i.messageId));
  }
});
