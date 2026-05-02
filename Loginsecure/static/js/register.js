/* register.js — live validation for registration form */

const pw       = document.getElementById('password');
const confirm  = document.getElementById('confirm_password');
const fill     = document.getElementById('strengthFill');
const label    = document.getElementById('strengthLabel');
const matchHint= document.getElementById('matchHint');
const togglePw = document.getElementById('togglePw');
const btn      = document.getElementById('registerBtn');
const form     = document.getElementById('registerForm');

// Toggle password visibility
togglePw.addEventListener('click', () => {
  pw.type = pw.type === 'password' ? 'text' : 'password';
});

// Requirements
const reqs = {
  len:     { el: document.getElementById('req-len'),     test: v => v.length >= 8 },
  upper:   { el: document.getElementById('req-upper'),   test: v => /[A-Z]/.test(v) },
  lower:   { el: document.getElementById('req-lower'),   test: v => /[a-z]/.test(v) },
  digit:   { el: document.getElementById('req-digit'),   test: v => /\d/.test(v) },
  special: { el: document.getElementById('req-special'), test: v => /[@$!%*?&_\-#]/.test(v) }
};

function calcStrength(v) {
  let score = 0;
  for (const r of Object.values(reqs)) if (r.test(v)) score++;
  return score;
}

pw.addEventListener('input', () => {
  const v = pw.value;
  const score = calcStrength(v);

  // Update requirement dots
  for (const [, r] of Object.entries(reqs)) {
    r.el.classList.toggle('met', r.test(v));
  }

  // Strength bar
  const pct = (score / 5) * 100;
  fill.style.width = pct + '%';
  const colors  = ['', '#f43f5e','#f97316','#f59e0b','#22c55e','#10b981'];
  const labels  = ['', 'Very weak','Weak','Fair','Strong','Very strong'];
  fill.style.background = colors[score] || 'transparent';
  label.textContent  = v ? labels[score] : 'Enter a password to check strength';
  label.style.color  = colors[score] || '';

  checkMatch();
});

confirm.addEventListener('input', checkMatch);

function checkMatch() {
  if (!confirm.value) { matchHint.textContent = ''; return; }
  if (pw.value === confirm.value) {
    matchHint.textContent = '✓ Passwords match';
    matchHint.style.color = 'var(--success)';
  } else {
    matchHint.textContent = '✕ Passwords do not match';
    matchHint.style.color = 'var(--danger)';
  }
}

// Submit loader
form.addEventListener('submit', () => {
  btn.querySelector('.btn-text').style.display = 'none';
  btn.querySelector('.btn-loader').style.display = 'inline';
  btn.disabled = true;
});
