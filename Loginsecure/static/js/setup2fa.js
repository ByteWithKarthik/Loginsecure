/* setup2fa.js — QR generation and step unlock */

const generateBtn = document.getElementById('generateQRBtn');
const qrSection   = document.getElementById('qrSection');
const qrImage     = document.getElementById('qrImage');
const secretEl    = document.getElementById('totpSecret');
const step3       = document.getElementById('step3');
const copyBtn     = document.getElementById('copySecret');

if (generateBtn) {
  generateBtn.addEventListener('click', async () => {
    generateBtn.textContent = 'Generating…';
    generateBtn.disabled = true;

    try {
      const res  = await fetch('/generate-2fa-secret');
      const data = await res.json();

      qrImage.src      = `data:image/png;base64,${data.qr_code}`;
      secretEl.textContent = data.secret;
      qrSection.style.display = 'block';

      // Unlock step 3
      step3.style.opacity       = '1';
      step3.style.pointerEvents = 'auto';
      step3.style.transition    = 'opacity .4s';

      generateBtn.textContent = 'Regenerate';
      generateBtn.disabled    = false;
    } catch (err) {
      generateBtn.textContent = 'Error — retry';
      generateBtn.disabled    = false;
    }
  });
}

if (copyBtn) {
  copyBtn.addEventListener('click', () => {
    navigator.clipboard.writeText(secretEl.textContent).then(() => {
      copyBtn.title = 'Copied!';
      setTimeout(() => { copyBtn.title = 'Copy secret'; }, 2000);
    });
  });
}
