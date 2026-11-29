// SPIG Authentication & Session Client

function switchTab(tab) {
  const loginForm = document.getElementById('form-login');
  const signupForm = document.getElementById('form-signup');
  const loginTab = document.getElementById('tab-login');
  const signupTab = document.getElementById('tab-signup');
  const alertBox = document.getElementById('auth-alert');
  alertBox.classList.add('hidden');

  if (tab === 'login') {
    loginForm.classList.remove('hidden');
    signupForm.classList.add('hidden');
    loginTab.className = "flex-1 pb-3 text-sm font-semibold text-cyan-400 border-b-2 border-cyan-400 transition flex items-center justify-center gap-2";
    signupTab.className = "flex-1 pb-3 text-sm font-semibold text-slate-400 border-b-2 border-transparent hover:text-slate-200 transition flex items-center justify-center gap-2";
  } else {
    loginForm.classList.add('hidden');
    signupForm.classList.remove('hidden');
    signupTab.className = "flex-1 pb-3 text-sm font-semibold text-cyan-400 border-b-2 border-cyan-400 transition flex items-center justify-center gap-2";
    loginTab.className = "flex-1 pb-3 text-sm font-semibold text-slate-400 border-b-2 border-transparent hover:text-slate-200 transition flex items-center justify-center gap-2";
  }
}

function quickFill(role) {
  switchTab('login');
  if (role === 'admin') {
    document.getElementById('login-identifier').value = 'admin@spig.io';
    document.getElementById('login-password').value = 'Admin@123';
  } else {
    document.getElementById('login-identifier').value = 'user@spig.io';
    document.getElementById('login-password').value = 'User@123';
  }
  showAlert('Demo credentials populated. Click "Authorize & Enter" to proceed.', 'info');
}

function togglePasswordVisibility(fieldId) {
  const field = document.getElementById(fieldId);
  field.type = field.type === 'password' ? 'text' : 'password';
}

function showAlert(message, type = 'error') {
  const alertBox = document.getElementById('auth-alert');
  alertBox.classList.remove('hidden', 'bg-red-950/80', 'border-red-800', 'text-red-400', 'bg-emerald-950/80', 'border-emerald-800', 'text-emerald-400', 'bg-cyan-950/80', 'border-cyan-800', 'text-cyan-400');
  
  if (type === 'error') {
    alertBox.className = "mb-4 p-3 rounded-lg text-xs font-medium flex items-center gap-2.5 bg-red-950/80 border border-red-800 text-red-400";
    alertBox.innerHTML = `<i class="fa-solid fa-triangle-exclamation"></i> <span>${message}</span>`;
  } else if (type === 'success') {
    alertBox.className = "mb-4 p-3 rounded-lg text-xs font-medium flex items-center gap-2.5 bg-emerald-950/80 border border-emerald-800 text-emerald-400";
    alertBox.innerHTML = `<i class="fa-solid fa-circle-check"></i> <span>${message}</span>`;
  } else {
    alertBox.className = "mb-4 p-3 rounded-lg text-xs font-medium flex items-center gap-2.5 bg-cyan-950/80 border border-cyan-800 text-cyan-400";
    alertBox.innerHTML = `<i class="fa-solid fa-circle-info"></i> <span>${message}</span>`;
  }
}

async function handleLogin(e) {
  e.preventDefault();
  const btn = document.getElementById('btn-login-submit');
  const originalHtml = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = `<i class="fa-solid fa-circle-notch fa-spin"></i> Authenticating...`;

  const identifier = document.getElementById('login-identifier').value.trim();
  const password = document.getElementById('login-password').value;

  try {
    const res = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username_or_email: identifier, password: password })
    });

    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.detail || 'Login failed');
    }

    // Save token in localStorage
    localStorage.setItem('spig_token', data.token);
    localStorage.setItem('spig_user', JSON.stringify(data.user));

    showAlert('Authentication successful! Initializing security workspace...', 'success');
    setTimeout(() => {
      window.location.href = '/';
    }, 700);
  } catch (err) {
    showAlert(err.message, 'error');
    btn.disabled = false;
    btn.innerHTML = originalHtml;
  }
}

async function handleSignup(e) {
  e.preventDefault();
  const btn = document.getElementById('btn-signup-submit');
  const originalHtml = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = `<i class="fa-solid fa-circle-notch fa-spin"></i> Registering...`;

  const fullName = document.getElementById('signup-fullname').value.trim();
  const username = document.getElementById('signup-username').value.trim();
  const email = document.getElementById('signup-email').value.trim();
  const role = document.getElementById('signup-role').value;
  const password = document.getElementById('signup-password').value;

  try {
    const res = await fetch('/api/auth/signup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        full_name: fullName,
        username: username,
        email: email,
        role: role,
        password: password
      })
    });

    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.detail || 'Registration failed');
    }

    localStorage.setItem('spig_token', data.token);
    localStorage.setItem('spig_user', JSON.stringify(data.user));

    showAlert('Account created successfully! Redirecting...', 'success');
    setTimeout(() => {
      window.location.href = '/';
    }, 700);
  } catch (err) {
    showAlert(err.message, 'error');
    btn.disabled = false;
    btn.innerHTML = originalHtml;
  }
}
