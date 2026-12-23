import firebaseRulesPlugin from '@firebase/eslint-plugin-security-rules';

export default [
  {
    ignores: ['dist/**/*', 'node_modules/**/*', 'src/**/*', 'tests/**/*', 'server.js', 'vite.config.js', 'eslint.config.js'],
  },
  firebaseRulesPlugin.configs['flat/recommended'],
];
