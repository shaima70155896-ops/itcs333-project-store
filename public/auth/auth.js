'use strict';

const guestForms = document.getElementById('guest-forms');
const loginForm = document.getElementById('login-form');
const registerForm = document.getElementById('register-form');
const profile = document.getElementById('profile');
const profileUser = document.getElementById('profile-user');
const logout = document.getElementById('logout');
const message = document.getElementById('account-message');
const banner = document.getElementById('error-banner');
const buttons = document.querySelectorAll('main button');

function showAccount(user) {
  guestForms.hidden = Boolean(user);
  profile.hidden = !user;
  profileUser.textContent = user?.username ?? '';
}

async function authRequest(action, data) {
  const options = action === 'me' ? undefined : {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data ?? {})
  };
  return apiFetch('/api/auth/' + action, options);
}

function authError(error) {
  if (error.error === 'VALIDATION') {
    return error.fields?.password === 'invalid'
      ? 'Enter a password up to 72 bytes long.'
      : 'Enter a valid username and password.';
  }
  if (error.error === 'USERNAME_TAKEN') return 'That username is taken.';
  if (error.error === 'INVALID_CREDENTIALS') return 'The username or password is incorrect.';
  return 'The request could not be completed. Try again.';
}

async function runAccountAction(action, data, onSuccess) {
  buttons.forEach((button) => { button.disabled = true; });
  hideBanner();
  banner.textContent = '';
  message.textContent = '';
  try {
    const response = await authRequest(action, data);
    if (!response) return;
    const body = await response.json();
    if (action === 'me' && response.status === 401) {
      onSuccess(null);
    } else if (response.ok) {
      onSuccess(body);
    } else {
      showBanner(authError(body));
    }
  } catch {
    showBanner('The account service returned an unexpected response.');
  } finally {
    buttons.forEach((button) => { button.disabled = false; });
  }
}

loginForm.addEventListener('submit', (event) => {
  event.preventDefault();
  runAccountAction('login', Object.fromEntries(new FormData(loginForm)), (user) => {
    loginForm.reset();
    registerForm.reset();
    showAccount(user);
    message.textContent = 'You are signed in.';
  });
});

registerForm.addEventListener('submit', (event) => {
  event.preventDefault();
  runAccountAction('register', Object.fromEntries(new FormData(registerForm)), (user) => {
    registerForm.reset();
    loginForm.elements.username.value = user.username;
    loginForm.elements.password.focus();
    message.textContent = 'Account created. Sign in to continue.';
  });
});

logout.addEventListener('click', () => {
  runAccountAction('logout', null, () => {
    showAccount(null);
    message.textContent = 'You are signed out.';
  });
});

runAccountAction('me', null, showAccount).finally(() => {
  if (profile.hidden) guestForms.hidden = false;
});
