'use strict';

document.addEventListener('DOMContentLoaded', () => {
  const form = document.getElementById('loginForm');
  const usernameInput = document.getElementById('usernameInput');
  const passwordInput = document.getElementById('passwordInput');
  const submitBtn = document.getElementById('submitBtn');
  const errorBox = document.getElementById('loginError');

  if (!form || !usernameInput || !passwordInput || !submitBtn || !errorBox) {
    return;
  }

  function showError(message) {
    errorBox.textContent = message;
    usernameInput.setAttribute('aria-invalid', 'true');
    passwordInput.setAttribute('aria-invalid', 'true');
  }

  function clearError() {
    errorBox.textContent = '';
    usernameInput.removeAttribute('aria-invalid');
    passwordInput.removeAttribute('aria-invalid');
  }

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    clearError();

    const username = usernameInput.value.trim();
    const password = passwordInput.value;
    if (!username || !password) {
      showError('Please enter both username and password.');
      (username ? passwordInput : usernameInput).focus();
      return;
    }

    submitBtn.disabled = true;
    try {
      const response = await fetch('/api/login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'decoyx',
        },
        body: JSON.stringify({ username, password }),
      });

      if (response.ok) {
        window.location.assign('/');
        return;
      }

      const data = await response.json().catch(() => ({}));
      showError(data.error || 'Sign-in failed. Please try again.');
      passwordInput.value = '';
      passwordInput.focus();
    } catch (_networkError) {
      showError('Unable to reach the DECOY-X server. Check your connection.');
    } finally {
      submitBtn.disabled = false;
    }
  });
});
