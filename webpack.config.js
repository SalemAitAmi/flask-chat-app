const path = require('path');

module.exports = {
  mode: 'development', // switch to 'production' for optimized builds
  entry: path.resolve(__dirname, 'static/js/app.js'), // adjust if your Flask static folder differs
  output: {
    filename: 'bundle.js',
    path: path.resolve(__dirname, 'static/dist'), // output folder Flask can serve
    publicPath: '/static/dist/',
  },
  module: {
    rules: [
      {
        test: /\.js$/,
        type: 'javascript/esm',   // <-- force ES module parsing
      }
    ],
  },
  resolve: {
    extensions: ['.js'],
    alias: {
      '@hashes': path.resolve(__dirname, 'node_modules/@noble/hashes'),
      '@curves': path.resolve(__dirname, 'node_modules/@noble/curves'),
      '@ed25519': path.resolve(__dirname, 'node_modules/@noble/ed25519'),
      '@ciphers': path.resolve(__dirname, 'node_modules/@noble/ciphers'),
    },
  },
  devtool: 'source-map',
};
