/* totp.js — OTP digit input + countdown ring */

const digits  = Array.from(document.querySelectorAll('.otp-digit'));
const hidden  = document.getElementById('totp_code');
const form    = document.getElementById('totpForm');
const ring    = document.getElementById('timerRing');
const timeLbl = document.getElementById('timerLabel');

// --- OTP digit navigation ---
digits.forEach((d, i) => {
  d.addEventListener('input', () => {
    d.value = d.value.replace(/\D/, '');
    if (d.value && i < digits.length - 1) digits[i + 1].focus();
    syncHidden();
  });
  d.addEventListener('keydown', e => {
    if (e.key === 'Backspace' && !d.value && i > 0) digits[i - 1].focus();
  });
  d.addEventListener('paste', e => {
    e.preventDefault();
    const paste = (e.clipboardData || window.clipboardData).getData('text').replace(/\D/g, '');
    paste.split('').slice(0, 6).forEach((ch, j) => {
      if (digits[j]) digits[j].value = ch;
    });
    syncHidden();
    const next = Math.min(paste.length, digits.length - 1);
    digits[next].focus();
  });
});

function syncHidden() {
  hidden.value = digits.map(d => d.value).join('');
}

// --- TOTP 30-second countdown ring ---
const CIRCUMFERENCE = 2 * Math.PI * 20; // r=20

function updateTimer() {
  const now  = Math.floor(Date.now() / 1000);
  const secs = 30 - (now % 30);
  const pct  = secs / 30;

  timeLbl.textContent = secs;
  ring.style.strokeDashoffset = CIRCUMFERENCE * (1 - pct);

  // Color shift: green → yellow → red
  if (secs > 15)      ring.style.stroke = 'var(--accent)';
  else if (secs > 8)  ring.style.stroke = 'var(--warning)';
  else                ring.style.stroke = 'var(--danger)';
}

updateTimer();
setInterval(updateTimer, 1000);

// Submit
form.addEventListener('submit', e => {
  syncHidden();
  if (hidden.value.length !== 6) {
    e.preventDefault();
    digits[0].focus();
  }
});
