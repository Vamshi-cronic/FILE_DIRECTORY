# FILE_DIRECTORY

Stores files and directories securely.

# Secure Vault

Angular + Flask + MongoDB starter for a client-side encrypted folder/text vault.

## Security model
- Account passwords are hashed with Werkzeug; JWT protects API routes.
- Vault data is encrypted in the browser with AES-256-GCM before upload.
- A random 256-bit vault key encrypts the JSON folder tree.
- The vault key is wrapped with a key derived from the user's vault secret using PBKDF2-SHA256 (600,000 iterations).
- MongoDB stores ciphertext, salt, IVs, and the wrapped vault key — never plaintext files or the actual secret.
- Read mode is read-only in the UI and API.

**Important:** Losing the vault secret means the vault cannot be decrypted. Keep a secure offline backup. This is a starter implementation; before public deployment add HTTPS, rate limiting, refresh-token/session controls, CSRF strategy if using cookies, audit logging, backups, and security review.

## Backend setup
```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Set DB_PASSWORD and replace JWT_SECRET in .env. Keep .env private.
python app.py
```
Backend runs at http://127.0.0.1:5001, matching the API URL used by the frontend.

## Frontend setup
Use Node 20+.
```bash
cd frontend
npm install
npm start
```
Open http://localhost:4200.

## First use
1. Register an account and log in.
2. Choose Write Mode and enter a vault secret. In the notes workspace, type a folder name to open an existing folder or create and enter a new one. Create notes separately, write content, and save each note to the workspace. Click **Submit to vault** to encrypt and store the folder structure and notes in MongoDB. Creating folders/files or saving note content alone does not write to MongoDB.
3. Later choose Read Mode and enter the same vault secret to browse a read-only view.

The account password and vault secret are separate. The backend cannot recover the vault secret.
