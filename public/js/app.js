// ═══════════════════════════════════════════════
// SecurePay — Core Application JavaScript
// ═══════════════════════════════════════════════

// Toast notifications
function showToast(message, type = 'info') {
  const container = document.getElementById('toast-container');
  if (!container) return;
  const toast = document.createElement('div');
  toast.className = `toast toast-${type}`;
  const icons = { success: 'check-circle', error: 'circle-xmark', warning: 'triangle-exclamation', info: 'circle-info' };
  toast.innerHTML = `<i class="fas fa-${icons[type] || 'circle-info'}"></i> ${message}`;
  container.appendChild(toast);
  setTimeout(() => { toast.style.opacity = '0'; toast.style.transform = 'translateX(100%)'; setTimeout(() => toast.remove(), 300); }, 4000);
}

// Online/Offline detection
function updateOnlineStatus() {
  const banner = document.getElementById('offline-banner');
  const statusEl = document.getElementById('onlineStatus');
  if (navigator.onLine) {
    if (banner) banner.classList.add('hidden');
    if (statusEl) statusEl.innerHTML = '<span class="status-dot online"></span> Online';
  } else {
    if (banner) banner.classList.remove('hidden');
    if (statusEl) statusEl.innerHTML = '<span class="status-dot offline"></span> Offline';
  }
}

window.addEventListener('online', () => { updateOnlineStatus(); showToast('Back online! Syncing...', 'success'); });
window.addEventListener('offline', () => { updateOnlineStatus(); showToast('You are offline. Tokens can still be generated & transferred.', 'warning'); });
document.addEventListener('DOMContentLoaded', updateOnlineStatus);

// Register Service Worker
if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register('/sw.js').then(reg => {
    console.log('✅ Service Worker registered');
  }).catch(err => console.log('Service Worker registration failed:', err));
}
