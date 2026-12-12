const { migrate } = require('./db'); const { createApp } = require('./app');
migrate().then(() => createApp().listen(process.env.PORT || 3000, () => console.log('TrustVault up')))
  .catch(e => { console.error(e); process.exit(1); });
