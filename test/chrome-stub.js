// Test-only stand-in for the chrome.storage API, which does not exist
// outside an extension context.
window.__store = {};
window.chrome = {
  storage: {
    local: {
      get: (keys, cb) => cb(window.__store),
      set: (obj) => Object.assign(window.__store, obj),
    },
  },
};
