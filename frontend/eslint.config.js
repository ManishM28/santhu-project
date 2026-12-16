import ts from 'typescript-eslint'
export default [{files:['*.tsx','*.ts'],languageOptions:{parser:ts.parser},rules:{'no-debugger':'error','no-constant-condition':'error','no-dupe-keys':'error'}}]
