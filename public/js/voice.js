// Voice Command System using Web Speech API
function startVoiceCommand() {
  if (!('webkitSpeechRecognition' in window) && !('SpeechRecognition' in window)) {
    showToast('Voice commands not supported in this browser', 'error');
    return;
  }
  const modal = document.getElementById('voiceModal');
  if (modal) modal.classList.add('show');

  const SpeechRecognition = window.SpeechRecognition || window.webkitSpeechRecognition;
  const recognition = new SpeechRecognition();
  recognition.lang = 'en-IN';
  recognition.continuous = false;
  recognition.interimResults = true;

  recognition.onresult = (event) => {
    const transcript = Array.from(event.results).map(r => r[0].transcript).join('');
    const el = document.getElementById('voiceTranscript');
    if (el) el.textContent = `"${transcript}"`;

    if (event.results[0].isFinal) {
      processVoiceCommand(transcript.toLowerCase());
      setTimeout(() => { if (modal) modal.classList.remove('show'); }, 1500);
    }
  };
  recognition.onerror = () => {
    const s = document.getElementById('voiceStatus');
    if (s) s.textContent = 'Could not understand. Try again.';
    setTimeout(() => { if (modal) modal.classList.remove('show'); }, 1500);
  };
  recognition.onend = () => {
    const s = document.getElementById('voiceStatus');
    if (s) s.textContent = 'Processing...';
  };
  recognition.start();
}

function processVoiceCommand(text) {
  const amountMatch = text.match(/(?:send|pay|transfer)\s*(?:₹|rs\.?|rupees?)?\s*(\d+)/i);
  if (amountMatch) {
    const amount = amountMatch[1];
    window.location.href = '/generate';
    sessionStorage.setItem('voiceAmount', amount);
    showToast(`Generating token for ₹${parseInt(amount).toLocaleString('en-IN')}`, 'success');
    return;
  }
  if (text.includes('balance') || text.includes('wallet')) { window.location.href = '/dashboard'; return; }
  if (text.includes('history') || text.includes('log')) { window.location.href = '/history'; return; }
  if (text.includes('scan') || text.includes('receive')) { window.location.href = '/receive'; return; }
  showToast('Try: "Send 500 rupees" or "Check balance"', 'info');
}

// Auto-fill voice amount on generate page
document.addEventListener('DOMContentLoaded', () => {
  const va = sessionStorage.getItem('voiceAmount');
  if (va && document.getElementById('amountInput')) {
    document.getElementById('amountInput').value = va;
    if (typeof updateAmountDisplay === 'function') updateAmountDisplay();
    sessionStorage.removeItem('voiceAmount');
  }
});
