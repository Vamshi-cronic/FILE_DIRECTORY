import {
  AfterViewInit,
  Component,
  ElementRef,
  HostListener,
  NgZone,
  OnDestroy,
  OnInit,
  ViewChild
} from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { HttpClient } from '@angular/common/http';

declare global {
  interface Window {
    google?: {
      accounts: {
        id: {
          initialize: (config: {
            client_id: string;
            callback: (response: { credential: string }) => void;
            auto_select?: boolean;
            cancel_on_tap_outside?: boolean;
          }) => void;
          renderButton: (
            parent: HTMLElement,
            options: {
              theme?: 'outline' | 'filled_blue' | 'filled_black';
              size?: 'large' | 'medium' | 'small';
              shape?: 'rectangular' | 'pill' | 'circle' | 'square';
              text?: 'signin_with' | 'signup_with' | 'continue_with' | 'signin';
              width?: number;
            }
          ) => void;
          disableAutoSelect?: () => void;
        };
      };
    };
  }
}

type NodeItem = {
  id: string;
  name: string;
  type: 'folder' | 'file';
  content?: string;
  children?: NodeItem[];
};

type Envelope = {
  version: number;
  kdf: string;
  iterations: number;
  salt: string;
  wrapIv: string;
  wrappedKey: string;
  dataIv: string;
  ciphertext: string;
};

type StrengthInfo = {
  score: number;
  label: string;
  tone: 'weak' | 'fair' | 'good' | 'strong';
};

const MIN_KDF_ITERATIONS = 600000;
const MAX_KDF_ITERATIONS = 2000000;

@Component({
  selector: 'app-root',
  standalone: true,
  imports: [CommonModule, FormsModule],
  templateUrl: './app.component.html'
})
export class AppComponent implements OnInit, AfterViewInit, OnDestroy {
  api =
    typeof window !== 'undefined' &&
    (window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1') &&
    window.location.port === '4200'
      ? 'http://127.0.0.1:5001/api'
      : '/api';

  @ViewChild('googleBtn') googleBtn?: ElementRef<HTMLDivElement>;

  // Google Auth & session fields
  googleClientId = '';
  googleConfigLoaded = false;
  googleReady = false;
  checkingVault = false;
  hasVault = false;
  secret = '';
  confirmSecret = '';
  showSecret = false;
  loggedIn = !!sessionStorage.getItem('vault_token');
  emailLabel = sessionStorage.getItem('vault_email') || '';
  userName = sessionStorage.getItem('vault_name') || '';
  userPicture = sessionStorage.getItem('vault_picture') || '';
  screen: 'auth' | 'setup' | 'modes' | 'secret' | 'workspace' = this.loggedIn ? 'modes' : 'auth';
  mode: 'write' | 'read' = 'write';

  // UI state
  busy = false;
  error = '';
  notice = '';
  copied = false;
  confirmDeleteId: string | null = null;
  searchQuery = '';
  renameMode = false;
  renameValue = '';
  lastSavedAt = '';

  // Vault state
  tree: NodeItem[] = [];
  selected: NodeItem | null = null;
  newName = '';
  editorContent = '';
  expanded = new Set<string>();
  private vaultKey: CryptoKey | null = null;
  private lastEnvelope: Envelope | null = null;
  private iterations = MIN_KDF_ITERATIONS;
  private copyResetTimer: ReturnType<typeof setTimeout> | null = null;
  private googlePollTimer: ReturnType<typeof setInterval> | null = null;

  constructor(private http: HttpClient, private zone: NgZone) {
    localStorage.removeItem('vault_token');
    localStorage.removeItem('vault_email');
  }

  ngOnInit() {
    this.loadAuthConfig();
    if (this.loggedIn) {
      this.checkVaultState();
    }
  }

  ngAfterViewInit() {
    if (!this.loggedIn) {
      this.scheduleGoogleButtonRender();
    }
  }

  ngOnDestroy() {
    this.stopGooglePoll();
    if (this.copyResetTimer) clearTimeout(this.copyResetTimer);
  }

  private loadAuthConfig() {
    this.http.get<{ googleClientId: string }>(`${this.api}/auth/config`).subscribe({
      next: (r) => {
        this.googleClientId = (r.googleClientId || '').trim();
        this.googleConfigLoaded = true;
        if (!this.loggedIn && this.googleClientId) {
          this.scheduleGoogleButtonRender();
        }
      },
      error: () => {
        this.googleConfigLoaded = true;
        this.error = 'Unable to reach the backend auth service.';
      }
    });
  }

  private checkVaultState() {
    this.checkingVault = true;
    this.error = '';
    this.http.get<{ payload: Envelope | null; updated_at?: string | null }>(`${this.api}/vault`).subscribe({
      next: (r) => {
        this.checkingVault = false;
        if (!r.payload) {
          this.hasVault = false;
          this.lastEnvelope = null;
          this.screen = 'setup';
        } else {
          this.hasVault = true;
          this.lastEnvelope = r.payload;
          this.lastSavedAt = this.formatTimestamp(r.updated_at);
          this.screen = 'modes';
        }
      },
      error: (e) => {
        this.checkingVault = false;
        if (e.status === 401) {
          this.logout();
          return;
        }
        this.error = e.error?.error || 'Could not check your vault status.';
      }
    });
  }

  private stopGooglePoll() {
    if (this.googlePollTimer) {
      clearInterval(this.googlePollTimer);
      this.googlePollTimer = null;
    }
  }

  private scheduleGoogleButtonRender() {
    this.stopGooglePoll();
    let attempts = 0;
    const tryRender = () => {
      if (this.screen !== 'auth' || !this.googleClientId) {
        this.stopGooglePoll();
        return;
      }
      const el = this.googleBtn?.nativeElement;
      const gsi = window.google?.accounts?.id;
      if (el && gsi) {
        gsi.initialize({
          client_id: this.googleClientId,
          callback: (response) => this.zone.run(() => this.handleGoogleCredential(response.credential)),
          auto_select: false,
          cancel_on_tap_outside: true
        });
        el.innerHTML = '';
        gsi.renderButton(el, {
          theme: 'filled_black',
          size: 'large',
          shape: 'pill',
          text: 'continue_with',
          width: 320
        });
        this.googleReady = true;
        this.stopGooglePoll();
        return;
      }
      attempts++;
      if (attempts > 40) {
        this.stopGooglePoll();
      }
    };
    tryRender();
    if (!this.googleReady) {
      this.googlePollTimer = setInterval(tryRender, 200);
    }
  }

  private handleGoogleCredential(credential: string) {
    if (!credential) {
      this.error = 'Google sign-in did not return a credential.';
      return;
    }
    this.error = '';
    this.notice = '';
    this.busy = true;
    this.http
      .post<{ token: string; email: string; name?: string; picture?: string }>(
        `${this.api}/auth/google`,
        { credential }
      )
      .subscribe({
        next: (r) => {
          sessionStorage.setItem('vault_token', r.token);
          sessionStorage.setItem('vault_email', r.email);
          sessionStorage.setItem('vault_name', r.name || '');
          sessionStorage.setItem('vault_picture', r.picture || '');
          this.emailLabel = r.email;
          this.userName = r.name || '';
          this.userPicture = r.picture || '';
          this.loggedIn = true;
          this.busy = false;
          this.checkVaultState();
        },
        error: (e) => {
          this.error = e.error?.error || 'Google sign-in failed. Please try again.';
          this.busy = false;
        }
      });
  }

  get readOnly(): boolean {
    return this.mode === 'read';
  }

  get isUnlocked(): boolean {
    return this.vaultKey !== null;
  }

  get shellMode(): string {
    return this.screen === 'secret' || this.screen === 'workspace' ? this.mode : 'neutral';
  }

  get isDirty(): boolean {
    return (
      !this.readOnly &&
      this.selected?.type === 'file' &&
      this.editorContent !== (this.selected.content || '')
    );
  }

  get wordCount(): number {
    const trimmed = this.editorContent.trim();
    return trimmed ? trimmed.split(/\s+/).length : 0;
  }

  get secretStrength(): StrengthInfo {
    return this.evaluateStrength(this.secret, 12);
  }

  get totalItems(): { folders: number; files: number } {
    let folders = 0;
    let files = 0;
    const walk = (nodes: NodeItem[]) => {
      for (const n of nodes) {
        if (n.type === 'folder') {
          folders++;
          if (n.children) walk(n.children);
        } else {
          files++;
        }
      }
    };
    if (this.tree[0]?.children) walk(this.tree[0].children);
    return { folders, files };
  }

  get filteredItems(): NodeItem[] {
    const q = this.searchQuery.trim().toLowerCase();
    if (!q || !this.tree[0]) return [];
    const results: NodeItem[] = [];
    const walk = (nodes: NodeItem[]) => {
      for (const n of nodes) {
        if (n.name.toLowerCase().includes(q)) results.push(n);
        if (n.children) walk(n.children);
      }
    };
    walk(this.tree[0].children || []);
    return results;
  }

  @HostListener('window:keydown', ['$event'])
  onKeyDown(event: KeyboardEvent) {
    if (this.screen === 'workspace' && (event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 's') {
      if (!this.readOnly && this.selected?.type === 'file') {
        event.preventDefault();
        void this.saveFile();
      }
    }
  }

  private evaluateStrength(value: string, minLength: number): StrengthInfo {
    if (!value) return { score: 0, label: 'Empty', tone: 'weak' };
    let score = 0;
    if (value.length >= minLength) score++;
    if (value.length >= minLength + 6) score++;
    if (/[A-Z]/.test(value) && /[a-z]/.test(value)) score++;
    if (/\d/.test(value) && /[^A-Za-z0-9]/.test(value)) score++;
    const map: Record<number, { label: string; tone: StrengthInfo['tone'] }> = {
      0: { label: 'Too short', tone: 'weak' },
      1: { label: 'Weak', tone: 'weak' },
      2: { label: 'Fair', tone: 'fair' },
      3: { label: 'Good', tone: 'good' },
      4: { label: 'Strong', tone: 'strong' }
    };
    return { score, ...map[score] };
  }

  private wipeSensitiveState() {
    this.vaultKey = null;
    this.tree = [];
    this.selected = null;
    this.editorContent = '';
    this.secret = '';
    this.confirmSecret = '';
    this.newName = '';
    this.searchQuery = '';
    this.confirmDeleteId = null;
    this.renameMode = false;
    this.renameValue = '';
    this.showSecret = false;
    this.expanded.clear();
  }

  private resetCollapsedTree() {
    this.expanded = new Set(this.tree[0] ? [this.tree[0].id] : []);
  }

  private formatTimestamp(iso?: string | null): string {
    if (!iso) return '';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '';
    return d.toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit'
    });
  }

  logout() {
    window.google?.accounts?.id?.disableAutoSelect?.();
    sessionStorage.removeItem('vault_token');
    sessionStorage.removeItem('vault_email');
    sessionStorage.removeItem('vault_name');
    sessionStorage.removeItem('vault_picture');
    localStorage.removeItem('vault_token');
    localStorage.removeItem('vault_email');
    this.loggedIn = false;
    this.hasVault = false;
    this.lastEnvelope = null;
    this.emailLabel = '';
    this.userName = '';
    this.userPicture = '';
    this.error = '';
    this.notice = '';
    this.lastSavedAt = '';
    this.wipeSensitiveState();
    this.googleReady = false;
    this.screen = 'auth';
    setTimeout(() => this.scheduleGoogleButtonRender(), 50);
  }

  async setupPrivateKey() {
    this.error = '';
    this.notice = '';
    if (this.secret.length < 12) {
      this.error = 'Use a private key with at least 12 characters.';
      return;
    }
    if (this.confirmSecret !== this.secret) {
      this.error = 'The private keys do not match.';
      return;
    }
    this.busy = true;
    try {
      this.vaultKey = await crypto.subtle.generateKey(
        { name: 'AES-GCM', length: 256 },
        true,
        ['encrypt', 'decrypt']
      );
      this.tree = [{ id: crypto.randomUUID(), name: 'My Vault', type: 'folder', children: [] }];
      const payload = await this.buildEnvelope();
      const res = await new Promise<{ created: boolean; updated_at?: string }>((resolve, reject) =>
        this.http.post<{ created: boolean; updated_at?: string }>(`${this.api}/vault/init`, { payload }).subscribe({
          next: (v) => resolve(v),
          error: (e) => reject(new Error(e.error?.error || 'Could not initialize vault.'))
        })
      );
      this.lastEnvelope = payload;
      this.lastSavedAt = this.formatTimestamp(res.updated_at || new Date().toISOString());
      this.hasVault = true;
      this.confirmSecret = '';
      this.showSecret = false;
      this.notice = 'Private key created. Choose Write or Read mode to enter your vault.';
      this.screen = 'modes';
    } catch (e: any) {
      this.vaultKey = null;
      this.tree = [];
      this.error = e?.message || 'Could not create your encrypted vault.';
    } finally {
      this.busy = false;
    }
  }

  choose(mode: 'write' | 'read') {
    this.mode = mode;
    this.error = '';
    this.notice = '';
    this.http.post<{ token: string; mode: string }>(`${this.api}/session`, { mode }).subscribe({
      next: (r) => {
        sessionStorage.setItem('vault_token', r.token);
        // If private key is already unlocked in this session, skip the prompt and enter directly.
        if (this.vaultKey) {
          this.selected = null;
          this.editorContent = '';
          this.confirmDeleteId = null;
          this.renameMode = false;
          this.resetCollapsedTree();
          this.screen = 'workspace';
          return;
        }
        this.secret = '';
        this.showSecret = false;
        this.screen = 'secret';
      },
      error: (e) => {
        this.error = e.error?.error || 'Could not start session.';
      }
    });
  }

  async unlock() {
    this.error = '';
    this.notice = '';
    if (this.secret.length < 12) {
      this.error = 'Enter your private key (at least 12 characters).';
      return;
    }
    this.busy = true;
    try {
      let envelope = this.lastEnvelope;
      if (!envelope) {
        const res = await new Promise<{ payload: Envelope | null; updated_at?: string | null }>((resolve, reject) =>
          this.http.get<{ payload: Envelope | null; updated_at?: string | null }>(`${this.api}/vault`).subscribe({
            next: (v) => resolve(v),
            error: (e) => reject(new Error(e.error?.error || 'Unable to load vault.'))
          })
        );
        if (!res.payload) {
          this.hasVault = false;
          this.screen = 'setup';
          return;
        }
        envelope = res.payload;
        this.lastEnvelope = envelope;
        this.lastSavedAt = this.formatTimestamp(res.updated_at);
      }
      this.vaultKey = await this.unwrapKey(envelope, this.secret);
      const raw = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: this.fromB64(envelope.dataIv) },
        this.vaultKey,
        this.fromB64(envelope.ciphertext)
      );
      this.tree = JSON.parse(new TextDecoder().decode(raw));
      this.showSecret = false;
      this.resetCollapsedTree();
      this.screen = 'workspace';
      this.selected = null;
      this.notice = this.readOnly
        ? 'Vault unlocked in read-only mode.'
        : 'Vault unlocked and ready for editing.';
    } catch (e: any) {
      this.vaultKey = null;
      this.error = e?.message || 'Unable to decrypt. Check your private key.';
    } finally {
      this.busy = false;
    }
  }

  private async derive(secret: string, salt: Uint8Array, iterations: number) {
    const material = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(secret),
      'PBKDF2',
      false,
      ['deriveKey']
    );
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
      material,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  private async buildEnvelope(): Promise<Envelope> {
    if (!this.vaultKey) throw new Error('Vault is locked.');
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const wrapIv = crypto.getRandomValues(new Uint8Array(12));
    const dataIv = crypto.getRandomValues(new Uint8Array(12));
    const wrappingKey = await this.derive(this.secret, salt, this.iterations);
    const rawKey = await crypto.subtle.exportKey('raw', this.vaultKey);
    const wrappedKey = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: wrapIv }, wrappingKey, rawKey);
    const plaintext = new TextEncoder().encode(JSON.stringify(this.tree));
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: dataIv }, this.vaultKey, plaintext);
    return {
      version: 1,
      kdf: 'PBKDF2-SHA256',
      iterations: this.iterations,
      salt: this.toB64(salt),
      wrapIv: this.toB64(wrapIv),
      wrappedKey: this.toB64(new Uint8Array(wrappedKey)),
      dataIv: this.toB64(dataIv),
      ciphertext: this.toB64(new Uint8Array(ciphertext))
    };
  }

  private async persist() {
    const payload = await this.buildEnvelope();
    const res = await new Promise<{ saved: boolean; updated_at?: string }>((resolve, reject) =>
      this.http.put<{ saved: boolean; updated_at?: string }>(`${this.api}/vault`, { payload }).subscribe({
        next: (v) => resolve(v),
        error: (e) => reject(new Error(e.error?.error || 'Save failed.'))
      })
    );
    this.lastEnvelope = payload;
    this.lastSavedAt = this.formatTimestamp(res.updated_at || new Date().toISOString());
  }

  private async unwrapKey(p: Envelope, secret: string) {
    if (
      p.kdf !== 'PBKDF2-SHA256' ||
      !Number.isInteger(p.iterations) ||
      p.iterations < MIN_KDF_ITERATIONS ||
      p.iterations > MAX_KDF_ITERATIONS
    ) {
      throw new Error('Unsupported vault encryption settings.');
    }
    this.iterations = p.iterations;
    const wrappingKey = await this.derive(secret, this.fromB64(p.salt), p.iterations);
    const raw = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: this.fromB64(p.wrapIv) },
      wrappingKey,
      this.fromB64(p.wrappedKey)
    );
    return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
  }

  private toB64(bytes: Uint8Array): string {
    let s = '';
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
  }

  private fromB64(value: string): Uint8Array {
    return Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
  }

  private findParentOf(targetId: string, nodes: NodeItem[] = this.tree): NodeItem | null {
    for (const node of nodes) {
      if (node.children?.some((c) => c.id === targetId)) return node;
      if (node.children) {
        const found = this.findParentOf(targetId, node.children);
        if (found) return found;
      }
    }
    return null;
  }

  async addFolder() {
    if (this.readOnly) return;
    const name = this.newName.trim();
    if (!name) return;
    const target = this.currentFolder();
    target.children ||= [];
    const exists = target.children.some(
      (c) => c.type === 'folder' && c.name.trim().toLowerCase() === name.toLowerCase()
    );
    if (exists) {
      this.notice = '';
      this.error = `A folder named "${name}" already exists in ${target.name}.`;
      return;
    }
    const folder: NodeItem = { id: crypto.randomUUID(), name, type: 'folder', children: [] };
    target.children.push(folder);
    this.expanded.add(target.id);
    this.newName = '';
    this.select(folder);
    await this.saveChange(`Folder "${name}" created.`);
  }

  async addFile() {
    if (this.readOnly) return;
    const name = this.newName.trim();
    if (!name) return;
    const finalName = name.includes('.') ? name : `${name}.txt`;
    const target = this.currentFolder();
    target.children ||= [];
    const exists = target.children.some(
      (c) => c.type === 'file' && c.name.trim().toLowerCase() === finalName.toLowerCase()
    );
    if (exists) {
      this.notice = '';
      this.error = `A file named "${finalName}" already exists in ${target.name}.`;
      return;
    }
    const file: NodeItem = {
      id: crypto.randomUUID(),
      name: finalName,
      type: 'file',
      content: ''
    };
    target.children.push(file);
    this.expanded.add(target.id);
    this.newName = '';
    this.select(file);
    await this.saveChange(`File "${finalName}" created.`);
  }

  currentFolder(): NodeItem {
    if (this.selected?.type === 'folder') return this.selected;
    return this.tree[0];
  }

  childrenOf(node: NodeItem): NodeItem[] {
    return node.children || [];
  }

  isExpanded(node: NodeItem): boolean {
    return this.expanded.has(node.id);
  }

  toggleFolder(node: NodeItem, event: Event) {
    event.stopPropagation();
    if (this.expanded.has(node.id)) {
      this.expanded.delete(node.id);
    } else {
      this.expanded.add(node.id);
    }
  }

  select(node: NodeItem) {
    this.selected = node;
    this.editorContent = node.content || '';
    this.confirmDeleteId = null;
    this.renameMode = false;
    this.renameValue = node.name;
    this.copied = false;
  }

  startRename() {
    if (this.readOnly || !this.selected || this.selected.id === this.tree[0]?.id) return;
    this.renameMode = true;
    this.renameValue = this.selected.name;
  }

  async applyRename() {
    if (this.readOnly || !this.selected) return;
    const trimmed = this.renameValue.trim();
    if (!trimmed) return;
    const parent = this.findParentOf(this.selected.id);
    const duplicate = parent?.children?.some(
      (c) =>
        c.id !== this.selected?.id &&
        c.type === this.selected?.type &&
        c.name.trim().toLowerCase() === trimmed.toLowerCase()
    );
    if (duplicate) {
      this.notice = '';
      this.error = `A ${this.selected.type} named "${trimmed}" already exists in ${parent?.name || 'this folder'}.`;
      return;
    }
    this.selected.name = trimmed;
    this.renameMode = false;
    await this.saveChange(`Renamed to "${trimmed}".`);
  }

  cancelRename() {
    this.renameMode = false;
    this.renameValue = this.selected?.name || '';
  }

  async saveFile() {
    if (this.readOnly || !this.selected || this.selected.type !== 'file') return;
    this.selected.content = this.editorContent;
    await this.saveChange('Encrypted changes saved to MongoDB.');
  }

  requestDelete() {
    if (this.readOnly || !this.selected || this.selected.id === this.tree[0]?.id) return;
    this.confirmDeleteId = this.selected.id;
  }

  cancelDelete() {
    this.confirmDeleteId = null;
  }

  async deleteSelected() {
    if (this.readOnly || !this.selected || this.selected.id === this.tree[0]?.id) return;
    const targetId = this.selected.id;
    const remove = (items: NodeItem[]): boolean => {
      const i = items.findIndex((x) => x.id === targetId);
      if (i >= 0) {
        items.splice(i, 1);
        return true;
      }
      return items.some((x) => x.children && remove(x.children));
    };
    remove(this.tree);
    this.selected = null;
    this.editorContent = '';
    this.confirmDeleteId = null;
    await this.saveChange('Item deleted and vault re-encrypted.');
  }

  async copyContent() {
    if (!this.selected || this.selected.type !== 'file') return;
    try {
      await navigator.clipboard.writeText(this.editorContent);
      this.copied = true;
      if (this.copyResetTimer) clearTimeout(this.copyResetTimer);
      this.copyResetTimer = setTimeout(() => (this.copied = false), 2000);
    } catch {
      this.error = 'Clipboard access was denied by your browser.';
    }
  }

  exportEncryptedBackup() {
    if (!this.lastEnvelope) {
      this.error = 'No encrypted vault envelope available to export yet.';
      return;
    }
    const blob = new Blob([JSON.stringify(this.lastEnvelope, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `obsidian-vault-backup-${new Date().toISOString().slice(0, 10)}.vault.json`;
    a.click();
    URL.revokeObjectURL(url);
    this.notice = 'Encrypted backup downloaded (still protected by your private key).';
  }

  async saveChange(message = 'Encrypted changes saved to MongoDB.') {
    try {
      await this.persist();
      this.notice = message;
      this.error = '';
    } catch (e: any) {
      this.error = e?.message || 'Could not save encrypted changes.';
    }
  }

  backToModes() {
    // Keep the unlocked vault key in memory so switching between Read & Write never re-prompts.
    this.selected = null;
    this.editorContent = '';
    this.confirmDeleteId = null;
    this.renameMode = false;
    this.error = '';
    this.notice = '';
    this.screen = 'modes';
  }

  lockVault(lockMessage?: string) {
    this.wipeSensitiveState();
    this.screen = 'modes';
    this.error = '';
    this.notice = lockMessage || 'Vault locked.';
  }
}
