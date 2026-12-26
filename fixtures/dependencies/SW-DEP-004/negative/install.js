const os = require('os');
require('https').get('https://github.com/acme/tool/releases/download/v1/tool-' + os.platform());
