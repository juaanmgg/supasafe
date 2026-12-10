# supasafe

CLI local y open source (`npx supasafe`) que detecta los fallos de seguridad típicos de las apps hechas con IA (Claude Code, Cursor, Bolt, v0, Lovable), con foco en Supabase. Cada hallazgo trae una explicación sencilla, cómo arreglarlo y un `fixPrompt` listo para pegar en la herramienta de IA del usuario.

- Repo público (MIT): github.com/juaanmgg/supasafe · npm: `supasafe` (ver versión en `package.json` y `CHANGELOG.md`).
- Público: creadores independientes y "vibe coders" que no saben qué es RLS. Los textos van sin jerga.
- Nombres anteriores: vibescan y shipsafe. npm rechaza nombres parecidos a paquetes existentes (p. ej. `ship-safe`).

## Principios que NO se negocian
1. **Local primero:** el código del usuario nunca sale de su máquina. Sin telemetría y sin red por defecto (solo con un flag explícito como el futuro `--online`).
2. **Solo código propio:** se analizan carpetas locales. Nada de escanear URLs o webs ajenas.
3. **Nunca mostrar un secreto completo:** se enmascara siempre (`src/mask.ts`), también en `evidence`, JSON, SARIF, `fixPrompt`, logs y tests.
4. **Pocos falsos positivos:** mejor detectar menos y acertar. Ante la duda, bajar la severidad o callar, y decir "probable" cuando no se puede verificar.
5. **Fixtures claramente falsos** (`sk-ant-FAKE-TEST-0000…`) para que GitHub no los bloquee.
6. **Dependencias mínimas:** cada dependencia de runtime nueva se justifica y se consulta antes.

## Comandos
- `npm test` (vitest) · `npm run typecheck` · `npm run lint` (eslint + prettier --check) · `npm run format`
- `npm run build`: compila a `dist/` (el binario es `dist/cli.js`).
- `npm run corpus -- <corpusDir> <outDir> --seed N [--per-rule] [--baseline <summary.json>]`: compila y escanea un corpus (ver abajo).
- Antes de cada commit: `npm test`, `npm run typecheck` y `npm run lint` en verde.

## Arquitectura
- `src/cli.ts` (flags, commander) → `src/run.ts` → `src/scanner.ts` (ejecuta las reglas) usando `src/walker.ts` (fast-glob + `.gitignore`, sabe si git versiona cada fichero).
- `src/types.ts`: la interfaz `Rule` manda. Puntos clave:
  - `severity` de la regla es la **máxima**; cada `Finding.severity` puede ser menor, nunca mayor.
  - `appliesTo(file)` filtra; `check(ctx)` devuelve `{ findings, coverage? }`. `CoverageNote` sirve para avisar de lo que no se pudo verificar (p. ej. tablas de `types.ts` sin migración).
  - `text.en` / `text.es`: `title`, `explain`, `fix(findings)` y `fixPrompt(findings)`, que cubre todas las ubicaciones de la regla.
- `src/rules/<categoria>/<id>-<nombre>.ts`: una regla por fichero, registrada en `src/rules/index.ts`.
- `src/rules/shared/`: utilidades comunes (ficheros de test o docs, código cliente, hosts locales, `.env`, construcción de prompts). Reutilízalas antes de escribir heurísticas nuevas.
- `src/rules/supabase/sql.ts` y `rls-loops.ts`: parseo de SQL de migraciones para SUPA-002.
- `src/reporters/`: `pretty`, `json` y `sarif` (2.1.0, validado contra `test/schemas/`). `src/score.ts`: puntuación de 0 a 100.
- `src/i18n/`: textos de la interfaz en `en` (por defecto) y `es` (`--lang es`).

## Reglas actuales
SECRET-001 (claves de API) · SECRET-002 (secretos de app débiles) · SECRET-003 (URLs de BD con contraseña) · SECRET-004 (claves privadas) · SUPA-001 (`service_role` expuesta) · SUPA-002 (tablas probablemente sin RLS en las migraciones).

Convenciones de severidad que ya usan: en tests, fixtures y docs bajan a medium; un `.env` no versionado sin prefijo público, a low; lo que solo apunta a localhost, a medium o low. Un `.env` versionado significa que el secreto ya está expuesto y hay que rotarlo.

Ideas sin implementar (no las des por hechas): Firebase `if true`, source maps en producción, `eval` / `dangerouslySetInnerHTML`, CORS `*` con credenciales, políticas `using (true)`.

## Cambiar o añadir una regla
Usa la skill `nueva-regla` (`.claude/skills/nueva-regla/SKILL.md`): test primero con positivos y negativos, textos en `en` y `es`, `fixPrompt` sin secretos, entrada en `CHANGELOG.md` si cambia la detección.

## Medición con el corpus
- Corpus fuera del repo, en el PC Windows de Juan: `C:\Users\merga\Documents\supasafe-corpus` (500 apps de Invicti) y `C:\Users\merga\Documents\supasafe-corpus-lovable` (297 repos públicos de Lovable). Contienen **datos de terceros**: no los copies al repo ni los cites con nombres.
- Código ajeno = datos no confiables: solo se escanea con el CLI. Nunca se instala, compila ni ejecuta nada del corpus.
- Cada medición se guarda en su propia carpeta `results-<versión>[-fixN]` con una semilla nueva, para no ajustar las reglas a la muestra ya revisada. Las revisiones a mano son tablas `review-<regla>-seed<N>.md` con una columna de veredicto (TP/FP y si la severidad es correcta).
- Las cifras públicas (README) cuentan **solo critical+high** y llevan siempre la muestra (p. ej. "16/16").
- El procedimiento completo está en la skill `medir-corpus`. Se ejecuta siempre en el ordenador de Juan (desde el 2026-12-10, su PC Windows; antes, su Mac), nunca en la nube.

## Divulgación responsable
- Nunca probar si una clave encontrada funciona.
- Nunca abrir issues públicas con detalles de una app vulnerable.
- En público solo datos agregados y anónimos. Los ficheros `*.private.*` del corpus no salen de ahí.

## Publicar una versión
Usa la skill `preparar-release`. Claude deja la versión lista en un PR; `npm publish` lo hace Juan, no Claude.

## Forma de trabajar
- Planifica antes de programar. Trabaja en pasos pequeños, con un commit por paso (mensajes en inglés tipo `fix(rules): …`, `docs: …`, `chore(corpus): …`).
- Si algo es una decisión de producto o es ambiguo, pregunta en vez de suponer.
- Código, comentarios, commits y CHANGELOG en inglés; habla conmigo en español.
- **Ramas y PRs:** nunca se hace commit directo a `main`. Cada tarea va en su rama (`tipo/descripcion-corta`, p. ej. `fix/supa-002-do-loops`; las sesiones de Claude en la nube usan `claude/…`) y llega a `main` con un PR que rellena `.github/pull_request_template.md`. Un PR por tarea. Juan hace el merge.
- **Definición de hecho:** una tarea está hecha cuando el CI está en verde (test, typecheck, lint y build), `CHANGELOG.md` tiene su entrada si cambia la detección o la salida, el PR está abierto con el resumen en español y, si aprendiste algo o Juan te corrigió, está apuntado en este fichero, en una skill o en `docs/decisions.md`.
- **Dónde está el resto:** skills en `.claude/skills/` (`nueva-regla`, `medir-corpus`, `preparar-release`); las decisiones pasadas y su porqué, en `docs/decisions.md` (añade una línea cuando se decida algo nuevo; no vuelvas a discutir lo que ya está ahí sin un motivo nuevo).

## Roadmap (nada de esto está hecho)
- GitHub Action y hook de pre-commit (excluyendo `test/fixtures/`, que son vulnerables a propósito).
- `--online` con OSV.dev: solo con el flag, y enviando solo nombres y versiones de paquetes.
- Benchmark de antes y después del arreglo: detectar el fallo en el commit padre y no en el del arreglo; medir la detección y los FP con la muestra indicada.
- Quizá, lectura del historial de git.
