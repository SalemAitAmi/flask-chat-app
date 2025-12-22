const path = require('path');

module.exports = {
  mode: 'development',
  entry: {
    bundle: path.resolve(__dirname, 'static/js/app.js'),
    'test-bundle': path.resolve(__dirname, 'static/js/test/refactored-test-runner.js')
  },
  output: {
    filename: '[name].js',
    path: path.resolve(__dirname, 'static/dist'),
    publicPath: '/static/dist/',
    library: {
      name: '[name]',
      type: 'umd',
      export: 'default'
    }
  },
  module: {
    rules: [
      {
        test: /\.js$/,
        type: 'javascript/esm',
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