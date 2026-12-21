(() => {
  const $ = (id) => document.getElementById(id);
  const TOKEN_KEY = 'cloudvault_token';

  let token = localStorage.getItem(TOKEN_KEY) || '';
  let currentUser = null;
  let selectedFile = null;
  let confirmCallback = null;

  function toast(msg, type = 'info') {
    const el = $('toast');
    el.textContent = msg;
    el.className = `toast show ${type === 'error' ? 'error' : type === 'success' ? 'success' : ''}`;
    clearTimeout(toast._t);
    toast._t = setTimeout(() => { el.className = 'toast'; }, 3500);
  }

  function formatBytes(bytes) {
    if (!bytes) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB'];
    const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
    return `${(bytes / Math.pow(1024, i)).toFixed(i === 0 ? 0 : 2)} ${units[i]}`;
  }

  function formatDate(iso) {
    try { return new Date(iso).toLocaleString(); } catch { return iso; }
  }

  function shortType(mime) {
    if (!mime) return 'FILE';
    if (mime.startsWith('image/')) return 'IMAGE';
    if (mime === 'application/pdf') return 'PDF';
    if (mime.includes('zip') || mime.includes('tar') || mime.includes('rar')) return 'ARCHIVE';
    if (mime.startsWith('text/')) return 'TEXT';
    if (mime.includes('word') || mime.includes('document')) return 'DOC';
    if (mime.includes('sheet') || mime.includes('excel')) return 'SHEET';
    return mime.split('/')[1]?.toUpperCase().slice(0, 8) || 'FILE';
  }

  async function api(url, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (token) headers.Authorization = `Bearer ${token}`;
    if (options.body && !(options.body instanceof FormData)) {
      headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(url, { ...options, headers });
    if (res.status === 401 && token) {
      logout(false);
      throw new Error('Session expired. Please sign in again.');
    }
    const isJson = (res.headers.get('content-type') || '').includes('application/json');
    const data = isJson ? await res.json() : null;
    if (!res.ok) {
      throw new Error(data?.error || `Request failed (${res.status})`);
    }
    return { res, data };
  }

  function openConfirm(title, message, onConfirm) {
    $('modalTitle').textContent = title;
    $('modalMessage').textContent = message;
    confirmCallback = onConfirm;
    $('confirmModal').hidden = false;
  }

  $('modalCancel').onclick = () => { $('confirmModal').hidden = true; confirmCallback = null; };
  $('modalConfirm').onclick = async () => {
    const fn = confirmCallback;
    $('confirmModal').hidden = true;
    confirmCallback = null;
    if (fn) await fn();
  };

  // Auth UI
  function switchAuthTab(mode) {
    const isLogin = mode === 'login';
    $('tabLogin').classList.toggle('active', isLogin);
    $('tabRegister').classList.toggle('active', !isLogin);
    $('loginForm').hidden = !isLogin;
    $('registerForm').hidden = isLogin;
    $('authError').hidden = true;
  }
  $('tabLogin').onclick = () => switchAuthTab('login');
  $('tabRegister').onclick = () => switchAuthTab('register');

  document.querySelectorAll('.toggle-pw').forEach((btn) => {
    btn.onclick = () => {
      const input = $(btn.dataset.target);
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      btn.textContent = show ? 'Hide' : 'Show';
    };
  });

  function showAuthError(msg) {
    $('authError').textContent = msg;
    $('authError').hidden = !msg;
  }

  $('loginForm').onsubmit = async (e) => {
    e.preventDefault();
    showAuthError('');
    $('loginBtn').disabled = true;
    try {
      const { data } = await api('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({
          email: $('loginEmail').value.trim(),
          password: $('loginPassword').value,
        }),
      });
      token = data.token;
      localStorage.setItem(TOKEN_KEY, token);
      currentUser = data.user;
      enterApp();
      toast('Signed in securely.', 'success');
    } catch (err) {
      showAuthError(err.message);
    } finally {
      $('loginBtn').disabled = false;
    }
  };

  $('registerForm').onsubmit = async (e) => {
    e.preventDefault();
    showAuthError('');
    $('regBtn').disabled = true;
    try {
      const { data } = await api('/api/auth/register', {
        method: 'POST',
        body: JSON.stringify({
          name: $('regName').value.trim(),
          email: $('regEmail').value.trim(),
          password: $('regPassword').value,
        }),
      });
      token = data.token;
      localStorage.setItem(TOKEN_KEY, token);
      currentUser = data.user;
      enterApp();
      toast(`Account created with role: ${currentUser.role}`, 'success');
    } catch (err) {
      showAuthError(err.message);
    } finally {
      $('regBtn').disabled = false;
    }
  };

  function logout(notify = true) {
    token = '';
    currentUser = null;
    localStorage.removeItem(TOKEN_KEY);
    $('appShell').hidden = true;
    $('authScreen').hidden = false;
    if (notify) toast('Signed out.');
  }
  $('logoutBtn').onclick = () => logout(true);

  // Navigation
  function showView(name) {
    document.querySelectorAll('.view').forEach((v) => { v.hidden = v.id !== `view-${name}`; });
    document.querySelectorAll('.nav-item').forEach((b) => { b.classList.toggle('active', b.dataset.view === name); });
    $('sidebar').classList.remove('open');
    if (name === 'overview') loadDashboard();
    if (name === 'files') loadFiles();
    if (name === 'activity') loadLogs();
    if (name === 'users') loadUsers();
    if (name === 'settings') populateSettings();
  }

  document.querySelectorAll('.nav-item').forEach((b) => {
    b.onclick = () => showView(b.dataset.view);
  });
  document.querySelectorAll('[data-goto]').forEach((b) => {
    b.onclick = () => showView(b.dataset.goto);
  });
  $('menuToggle').onclick = () => $('sidebar').classList.toggle('open');

  function enterApp() {
    $('authScreen').hidden = true;
    $('appShell').hidden = false;
    $('userDisplay').textContent = currentUser.name;
    $('roleBadge').textContent = currentUser.role;
    $('navUsers').hidden = !['Admin', 'Manager'].includes(currentUser.role);
    showView('overview');
  }

  // Dashboard
  async function loadDashboard() {
    try {
      const { data } = await api('/api/dashboard');
      $('statFiles').textContent = data.accessibleFiles;
      $('statSize').textContent = formatBytes(data.totalBytes);
      $('statRole').textContent = data.role;
      const pct = Math.min(100, Math.round((data.ownedBytes / Math.max(1, data.quotaBytes)) * 100));
      $('quotaBar').style.width = `${pct}%`;
      $('statQuota').textContent = `${formatBytes(data.ownedBytes)} of ${formatBytes(data.quotaBytes)} owned quota (${pct}%)`;

      const tbody = $('recentFilesTable').querySelector('tbody');
      tbody.replaceChildren();
      if (!data.recentFiles.length) {
        const tr = tbody.insertRow();
        const td = tr.insertCell();
        td.colSpan = 5;
        td.className = 'empty-cell';
        td.textContent = 'No encrypted files yet. Upload your first file!';
        return;
      }
      data.recentFiles.forEach((f) => {
        const tr = tbody.insertRow();
        tr.insertCell().textContent = f.name;
        tr.insertCell().textContent = shortType(f.mimeType);
        tr.insertCell().textContent = formatBytes(f.originalSize);
        const acc = tr.insertCell();
        const b = document.createElement('span');
        b.className = 'badge badge-role';
        b.textContent = f.accessRole;
        acc.append(b);
        tr.insertCell().textContent = formatDate(f.createdAt);
      });
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  // File Upload
  const dropArea = $('dropArea');
  const fileInput = $('fileInput');
  dropArea.onclick = () => fileInput.click();
  fileInput.onchange = () => {
    selectedFile = fileInput.files[0] || null;
    $('dropText').innerHTML = selectedFile
      ? `Selected: <strong>${escapeHtml(selectedFile.name)}</strong> (${formatBytes(selectedFile.size)})`
      : '<strong>Click to choose a file</strong> or drag &amp; drop here (max 10 MB)';
  };
  ['dragenter', 'dragover'].forEach((ev) => {
    dropArea.addEventListener(ev, (e) => { e.preventDefault(); dropArea.classList.add('drag'); });
  });
  ['dragleave', 'drop'].forEach((ev) => {
    dropArea.addEventListener(ev, (e) => { e.preventDefault(); dropArea.classList.remove('drag'); });
  });
  dropArea.addEventListener('drop', (e) => {
    const f = e.dataTransfer?.files?.[0];
    if (f) {
      selectedFile = f;
      $('dropText').innerHTML = `Selected: <strong>${escapeHtml(f.name)}</strong> (${formatBytes(f.size)})`;
    }
  });

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  $('uploadForm').onsubmit = async (e) => {
    e.preventDefault();
    if (!selectedFile) return toast('Please choose a file first.', 'error');
    $('uploadBtn').disabled = true;
    $('uploadBtn').textContent = 'Encrypting…';
    try {
      const fd = new FormData();
      fd.append('file', selectedFile);
      fd.append('accessRole', $('accessScope').value);
      await api('/api/files', { method: 'POST', body: fd });
      selectedFile = null;
      fileInput.value = '';
      $('dropText').innerHTML = '<strong>Click to choose a file</strong> or drag &amp; drop here (max 10 MB)';
      toast('File encrypted (AES-256-GCM) and uploaded.', 'success');
      loadFiles();
    } catch (err) {
      toast(err.message, 'error');
    } finally {
      $('uploadBtn').disabled = false;
      $('uploadBtn').textContent = 'Encrypt & Upload';
    }
  };

  // Files List
  let searchTimer;
  $('searchInput').oninput = () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(loadFiles, 200);
  };
  $('typeFilter').onchange = loadFiles;

  async function loadFiles() {
    try {
      const q = encodeURIComponent($('searchInput').value.trim());
      const type = encodeURIComponent($('typeFilter').value);
      const { data } = await api(`/api/files?q=${q}&type=${type}`);
      const tbody = $('filesTable').querySelector('tbody');
      tbody.replaceChildren();

      if (!data.files.length) {
        const tr = tbody.insertRow();
        const td = tr.insertCell();
        td.colSpan = 8;
        td.className = 'empty-cell';
        td.textContent = 'No matching encrypted files found.';
        return;
      }

      data.files.forEach((f) => {
        const tr = tbody.insertRow();
        const nameCell = tr.insertCell();
        nameCell.textContent = f.name;
        nameCell.title = `SHA-256: ${f.sha256Hash}`;

        tr.insertCell().textContent = shortType(f.mimeType);
        tr.insertCell().textContent = formatBytes(f.originalSize);

        const accCell = tr.insertCell();
        const badge = document.createElement('span');
        badge.className = 'badge badge-role';
        badge.textContent = f.accessRole;
        accCell.append(badge);

        tr.insertCell().textContent = f.ownerName;
        tr.insertCell().textContent = formatDate(f.createdAt);

        const intCell = tr.insertCell();
        const sha = document.createElement('span');
        sha.className = 'badge badge-ok mono';
        sha.textContent = f.sha256Hash.slice(0, 8);
        sha.title = `Full SHA-256: ${f.sha256Hash}`;
        intCell.append(sha);

        const act = tr.insertCell();
        act.className = 'actions-cell';

        const dl = document.createElement('button');
        dl.className = 'btn btn-ghost btn-sm';
        dl.textContent = 'Download';
        dl.onclick = () => downloadFile(f);
        act.append(dl);

        const ver = document.createElement('button');
        ver.className = 'btn btn-ghost btn-sm';
        ver.textContent = 'Verify';
        ver.onclick = () => verifyFile(f);
        act.append(ver);

        if (f.ownerId === currentUser.id || currentUser.role === 'Admin') {
          const del = document.createElement('button');
          del.className = 'btn btn-danger btn-sm';
          del.textContent = 'Delete';
          del.onclick = () => openConfirm(
            'Delete Encrypted File',
            `Permanently delete "${f.name}"? This cannot be undone.`,
            async () => {
              await api(`/api/files/${f.id}`, { method: 'DELETE' });
              toast('File deleted.', 'success');
              loadFiles();
            }
          );
          act.append(del);
        }
      });
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  async function downloadFile(f) {
    try {
      toast(`Decrypting & verifying ${f.name}…`);
      const { res } = await api(`/api/files/${f.id}/download`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = f.name;
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1500);
      toast('Decrypted & SHA-256 integrity verified!', 'success');
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  async function verifyFile(f) {
    try {
      const { data } = await api(`/api/files/${f.id}/verify`);
      if (data.verified) {
        toast(`Integrity OK — SHA-256 matches (${data.actualSha256.slice(0, 12)}…)`, 'success');
      } else {
        toast(`Integrity FAILED: ${data.reason || 'Hash mismatch'}`, 'error');
      }
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  // Activity logs
  $('refreshLogsBtn').onclick = loadLogs;
  async function loadLogs() {
    try {
      const { data } = await api('/api/logs');
      const tbody = $('logsTable').querySelector('tbody');
      tbody.replaceChildren();
      if (!data.logs.length) {
        const tr = tbody.insertRow();
        const td = tr.insertCell();
        td.colSpan = 6;
        td.className = 'empty-cell';
        td.textContent = 'No activity recorded yet.';
        return;
      }
      data.logs.forEach((l) => {
        const tr = tbody.insertRow();
        tr.insertCell().textContent = formatDate(l.created_at);
        tr.insertCell().textContent = l.user_email || '-';
        tr.insertCell().textContent = l.action;
        tr.insertCell().textContent = l.target || '-';
        tr.insertCell().textContent = l.details || '-';
        const st = tr.insertCell();
        const b = document.createElement('span');
        b.className = `badge ${l.status === 'success' ? 'badge-ok' : 'badge-bad'}`;
        b.textContent = l.status;
        st.append(b);
      });
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  // Users (Admin/Manager)
  async function loadUsers() {
    try {
      const { data } = await api('/api/users');
      const tbody = $('usersTable').querySelector('tbody');
      tbody.replaceChildren();
      data.users.forEach((u) => {
        const tr = tbody.insertRow();
        tr.insertCell().textContent = u.name;
        tr.insertCell().textContent = u.email;

        const roleCell = tr.insertCell();
        if (currentUser.role === 'Admin') {
          const sel = document.createElement('select');
          sel.className = 'filter-select';
          ['Admin', 'Manager', 'Employee'].forEach((r) => {
            const o = document.createElement('option');
            o.value = r;
            o.textContent = r;
            if (u.role === r) o.selected = true;
            sel.append(o);
          });
          sel.onchange = async () => {
            try {
              await api(`/api/users/${u.id}`, {
                method: 'PATCH',
                body: JSON.stringify({ role: sel.value }),
              });
              toast(`Updated ${u.email} to ${sel.value}.`, 'success');
            } catch (err) {
              toast(err.message, 'error');
              loadUsers();
            }
          };
          roleCell.append(sel);
        } else {
          roleCell.textContent = u.role;
        }

        const fp = tr.insertCell();
        fp.className = 'mono';
        fp.textContent = u.rsaFingerprint;

        const st = tr.insertCell();
        const b = document.createElement('span');
        b.className = `badge ${u.isActive ? 'badge-ok' : 'badge-bad'}`;
        b.textContent = u.isActive ? 'Active' : 'Disabled';
        st.append(b);

        tr.insertCell().textContent = formatDate(u.createdAt);
      });
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  // Settings
  function populateSettings() {
    $('profName').value = currentUser.name;
    $('profEmail').value = currentUser.email;
    $('profRole').value = currentUser.role;
    $('profFingerprint').value = currentUser.rsaFingerprint;
  }

  $('profileForm').onsubmit = async (e) => {
    e.preventDefault();
    try {
      const { data } = await api('/api/auth/me', {
        method: 'PATCH',
        body: JSON.stringify({ name: $('profName').value.trim() }),
      });
      currentUser = data.user;
      $('userDisplay').textContent = currentUser.name;
      toast('Profile updated.', 'success');
    } catch (err) {
      toast(err.message, 'error');
    }
  };

  $('passwordForm').onsubmit = async (e) => {
    e.preventDefault();
    try {
      await api('/api/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({
          currentPassword: $('curPass').value,
          newPassword: $('newPass').value,
        }),
      });
      $('passwordForm').reset();
      toast('Password changed successfully.', 'success');
    } catch (err) {
      toast(err.message, 'error');
    }
  };

  // Init
  (async () => {
    try {
      const metaRes = await fetch('/api/auth/meta');
      if (metaRes.ok) {
        const meta = await metaRes.json();
        $('firstUserHint').hidden = meta.hasUsers;
      }
    } catch { /* ignore */ }

    if (!token) return;
    try {
      const { data } = await api('/api/auth/me');
      currentUser = data.user;
      enterApp();
    } catch {
      logout(false);
    }
  })();
})();
