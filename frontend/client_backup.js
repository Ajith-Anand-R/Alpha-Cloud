// Local encrypted backup format ACBKWEB1. Each chunk authenticates the header and index.
(() => {
  const chunkSize = 1024 * 1024;
  const magic = new TextEncoder().encode('ACBKWEB1');
  const encoder = new TextEncoder();
  const status = () => document.getElementById('clientBackupStatus');

  function requireCrypto() {
    if (!window.isSecureContext || !crypto.subtle) {
      throw new Error('Local encryption requires HTTPS or localhost.');
    }
  }

  async function derive(pass, salt) {
    const material = await crypto.subtle.importKey('raw', encoder.encode(pass), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 600000 },
      material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
    );
  }

  function parameters(header, index) {
    const nonce = new Uint8Array(12);
    nonce.set(header.slice(24, 32));
    new DataView(nonce.buffer).setUint32(8, index);
    const aad = new Uint8Array(header.length + 4);
    aad.set(header);
    new DataView(aad.buffer).setUint32(header.length, index);
    return { name: 'AES-GCM', iv: nonce, additionalData: aad };
  }

  async function encrypt(file, pass) {
    requireCrypto();
    if (pass.length < 12) throw new Error('Use a passphrase of at least 12 characters.');
    const name = encoder.encode(file.name);
    if (name.length > 1024) throw new Error('Filename is too long.');
    const nameSize = new Uint8Array(4);
    new DataView(nameSize.buffer).setUint32(0, name.length);
    const plain = new Blob([nameSize, name, file]);
    if (plain.size > chunkSize * 0xffffffff) throw new Error('File exceeds format limit.');
    const header = new Uint8Array(40);
    header.set(magic);
    crypto.getRandomValues(header.subarray(8, 32));
    new DataView(header.buffer).setBigUint64(32, BigInt(plain.size));
    const key = await derive(pass, header.slice(8, 24));
    const parts = [header];
    for (let offset = 0, index = 0; offset < plain.size; offset += chunkSize, index++) {
      const bytes = await plain.slice(offset, offset + chunkSize).arrayBuffer();
      parts.push(await crypto.subtle.encrypt(parameters(header, index), key, bytes));
    }
    return new Blob(parts, { type: 'application/octet-stream' });
  }

  async function decrypt(file, pass) {
    requireCrypto();
    const header = new Uint8Array(await file.slice(0, 40).arrayBuffer());
    if (header.length !== 40 || !magic.every((byte, i) => header[i] === byte)) {
      throw new Error('Unrecognized backup format.');
    }
    const size = Number(new DataView(header.buffer).getBigUint64(32));
    const count = Math.ceil(size / chunkSize);
    if (!Number.isSafeInteger(size) || size < 4 || count > 0xffffffff || file.size !== 40 + size + count * 16) {
      throw new Error('Backup is incomplete or invalid.');
    }
    const key = await derive(pass, header.slice(8, 24));
    const parts = [];
    for (let offset = 40, index = 0; index < count; index++) {
      const length = Math.min(chunkSize, size - index * chunkSize) + 16;
      const bytes = await file.slice(offset, offset + length).arrayBuffer();
      parts.push(await crypto.subtle.decrypt(parameters(header, index), key, bytes));
      offset += length;
    }
    const plain = new Blob(parts);
    const nameSize = new DataView(await plain.slice(0, 4).arrayBuffer()).getUint32(0);
    if (nameSize > 1024 || nameSize + 4 > plain.size) throw new Error('Invalid backup metadata.');
    const name = new TextDecoder().decode(await plain.slice(4, 4 + nameSize).arrayBuffer());
    return { name: name.replace(/[\\/\u0000-\u001f]/g, '_'), blob: plain.slice(4 + nameSize) };
  }

  function save(blob, name) {
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  }

  document.addEventListener('DOMContentLoaded', () => {
    const bind = (id, work) => {
      const form = document.getElementById(id);
      if (!form) return;
      form.addEventListener('submit', async event => {
        event.preventDefault();
        const button = form.querySelector('button');
        button.disabled = true;
        status().textContent = 'Processing…';
        try {
          await work();
          form.reset();
        } catch (error) {
          status().textContent = error.message || 'Backup operation failed.';
        } finally {
          button.disabled = false;
        }
      });
    };
    bind('clientBackupForm', async () => {
      const file = document.getElementById('clientBackupFile').files[0];
      if (!file) throw new Error('Choose a file to encrypt first.');
      const pass = document.getElementById('clientBackupPass').value;
      const blob = await encrypt(file, pass);
      const filename = crypto.randomUUID() + '.acenc';
      const session = await api('/api/v2/uploads/init', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ filename, total_size: blob.size, visibility: 'private', dir_path: '/Backups/Encrypted' })
      });
      for (let index = 0, offset = 0; offset < blob.size; index++, offset += session.chunk_size) {
        await api('/api/v2/uploads/' + session.upload_id + '/chunks/' + index, {
          method: 'PUT', headers: { 'Content-Type': 'application/octet-stream' },
          body: blob.slice(offset, offset + session.chunk_size)
        });
      }
      await api('/api/v2/uploads/' + session.upload_id + '/complete', { method: 'POST' });
      status().textContent = 'Encrypted backup uploaded to Files → Backups → Encrypted.';
    });
    bind('clientRestoreForm', async () => {
      const file = document.getElementById('clientRestoreFile').files[0];
      if (!file) throw new Error('Choose an encrypted backup file first.');
      const pass = document.getElementById('clientRestorePass').value;
      const result = await decrypt(file, pass);
      save(result.blob, result.name || 'restored-file');
      status().textContent = 'Decrypted file downloaded.';
    });
  });
  window.AlphaClientBackup = { encrypt, decrypt };
})();
