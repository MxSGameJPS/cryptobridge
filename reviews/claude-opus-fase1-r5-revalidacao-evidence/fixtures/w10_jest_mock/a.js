global.console = { ...console, log: () => {} };
Object.assign(global, { TextEncoder: require('util').TextEncoder });
