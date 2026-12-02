# Paperline

A play-money sportsbook built on real games. Start with $10 of fake money and bet on tonight's NBA, NFL, college basketball, college football and NHL games. It has live odds, player props with progress bars, parlays and teasers. Scores and stats come from ESPN's public feeds and refresh every 3 seconds.

**No real money, ever.** Nothing here can be deposited, withdrawn or cashed out.

## Play it

Open the GitHub Pages site for this repository, or open `index.html` in a browser.

## Accounts

- **On GitHub Pages, or when you open the file directly:** sign up with a username and password. Accounts and progress are saved in that browser only.
- **Run your own server:** `node serve.cjs`, then open http://localhost:5180. Accounts are stored on that server in `data/accounts.json`, with scrambled (hashed) passwords. Any browser that opens the app through the server can log in, including phones on the same Wi-Fi. `data/` is never uploaded to GitHub.

## Files

- `index.html`: the whole app (phone layout, with a PC layout in Settings)
- `serve.cjs`: optional local server: hosts the app, relays ESPN data and stores accounts
- `paperline-desktop.html`: an earlier desktop-style layout

Data comes from ESPN's public site API. This project is not affiliated with ESPN or any league.
