# SendText

Send text anywhere without an email address or phone number.

Write a message, get an 8-character code, and share it. The recipient enters the code to read the message.

- **End-to-end encrypted:** text is encrypted in the browser with AES-256-GCM, using a key derived from the code. The code never reaches the server.
- **File attachments:** attach a zip or any other files (up to 10 files, 2 GB in total by default). Files and their names are encrypted in the browser the same way as the text. Large files are encrypted and uploaded in 8 MB pieces, and in Chrome and Edge large downloads are written straight to disk, so file size isn't limited by memory.
- **Expiring:** messages are deleted after 10 minutes, 1 hour, 1 day or 7 days, or right after the first read.
- **No account:** no sign-up, email, phone number or cookies.

## Run

Requires Node.js 18 or newer. There are no dependencies to install.

```bash
npm start
```

Open http://localhost:3000.

Settings (environment variables):

- `PORT`: port to listen on (default `3000`).
- `MAX_UPLOAD_MB`: largest total size of the files in one message, in MB (default `2048`). Make sure the server has enough disk space: files are kept until the message expires, for up to 7 days.

Encryption uses the browser's Web Crypto API, which only works on `https://` or `http://localhost`. Serve the app over HTTPS when you deploy it.

## Structure

- `server.js`: HTTP server and API. It stores encrypted messages in `data/messages.json` and encrypted attachments in `data/files/`.
- `public/`: the web page (`index.html`, `styles.css`, `app.js`).
