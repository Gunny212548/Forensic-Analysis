import js from '@eslint/js'
import reactHooks from 'eslint-plugin-react-hooks'
import globals from 'globals'

// Core ESLint `no-unused-vars` does not track JSX component tags (`<App />`,
// `<UserContext.Provider>`); mark JSX opening identifiers as used in scope
// without needing a heavy extra React plugin dependency.
const jsxUsesVarsPlugin = {
  rules: {
    'jsx-uses-vars': {
      create(context) {
        const sourceCode = context.sourceCode
        return {
          JSXOpeningElement(node) {
            const isMember = node.name && node.name.type === 'JSXMemberExpression'
            let name = node.name
            while (name && name.type === 'JSXMemberExpression') name = name.object
            if (name && name.type === 'JSXIdentifier' && (isMember || !/^[a-z]/.test(name.name))) {
              sourceCode.markVariableAsUsed(name.name, node)
            }
          },
        }
      },
    },
  },
}

export default [
  js.configs.recommended,
  {
    files: ['src/**/*.{js,jsx}'],
    plugins: {
      'react-hooks': reactHooks,
      local: jsxUsesVarsPlugin,
    },
    languageOptions: {
      ecmaVersion: 'latest',
      sourceType: 'module',
      parserOptions: {
        ecmaFeatures: { jsx: true },
      },
      globals: {
        ...globals.browser,
      },
    },
    rules: {
      'react-hooks/rules-of-hooks': 'error',
      'react-hooks/exhaustive-deps': 'warn',
      'local/jsx-uses-vars': 'error',
      'no-unused-vars': ['error', { argsIgnorePattern: '^_', varsIgnorePattern: '^_' }],
    },
  },
  {
    files: ['src/**/*.test.{js,jsx}', 'src/test/**/*.{js,jsx}'],
    languageOptions: {
      globals: {
        ...globals.browser,
        ...globals.node,
        describe: 'readonly',
        it: 'readonly',
        test: 'readonly',
        expect: 'readonly',
        vi: 'readonly',
        beforeEach: 'readonly',
        afterEach: 'readonly',
        beforeAll: 'readonly',
        afterAll: 'readonly',
      },
    },
  },
]
