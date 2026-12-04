# typd
<<<<<<< HEAD

Live, shareable plain-text pads on Cloudflare Workers. One Durable Object per pad holds its text,
optional password hash and live connections. Static files are served by Workers Assets.

## Run locally
    npm install
    npm run dev          # open http://localhost:8787 (not the HTML file)

## Deploy
    npx wrangler login   # once, opens the browser to sign in to Cloudflare
    npm run deploy       # prints your public URL: https://typd.<your-subdomain>.workers.dev

Custom domain: Cloudflare dashboard > Workers & Pages > typd > Settings > Domains & Routes > Add > Custom domain
(the domain must be on Cloudflare), or add to wrangler.jsonc:
    "routes": [{ "pattern": "typd.example.com", "custom_domain": true }]

Redeploy after any edit with `npm run deploy`. Durable Objects with SQLite storage work on the Workers Free plan.
=======
typd -  A virtual notepad accessible accross devices using Unique ID and Password that is real-time collaborative.
>>>>>>> 211643f2256434d5d0c8b60e67976946e9a74f07
