# opsh — un mini-shell en Python

Systèmes d'Exploitation · UIR / ESIN · Automne 2026 · Groupe TDC / TPD
Membres : **Mariam Sendoussi · Saad EL Bouhali · Gnassounni Yann Reynald Gérard Compaore**

## Description

`opsh` est un interpréteur de commandes écrit en Python qui reproduit le cœur de Bash
au-dessus des appels système Unix (`fork`, `execvp`, `waitpid`, `pipe`, `dup2`, `kill`, signaux).

- **Boucle REPL** : prompt `opsh>`, lecture, expansion, découpage, exécution, attente.
- **Builtins renommés** : `go` (cd), `quit` (exit), `path` (pwd), `say` (echo), `info` (help),
  `past` (history), `osinfo`, plus `export`, `jobs`, `fg`, `bg`.
- **Alias** : `list`=ls, `show`=cat, `copy`=cp, `move`=mv, `del`=rm, `newdir`=mkdir, `newfile`=touch.
- **Redirections** `>`, `>>`, `<` ; **pipes** écrits `->` (plusieurs étages possibles).
- **Arrière-plan** `&`, table des jobs, signaux `SIGINT` / `SIGCHLD` (pas de zombies).
- **Variables** : `X=val`, `$X`, `${X}`, `$?`, `$!`, `$$`, `export`, arithmétique `$((a+b))`.
- **Substitution** `$(cmd)` et `` `cmd` `` ; fichier de démarrage `~/.opshrc` ;
  historique (↑ ↓, `~/.opsh_history`) ; complétion TAB.
- **Mode script** : `if / else / fi`, `for … in … do … done`, `while … do … done`.

## Prérequis

- Linux, WSL2 Ubuntu ou macOS (`os.fork` n'existe pas sous Windows natif)
- Python **3.9 ou plus** (aucune bibliothèque externe)

## Exécution

```bash
git clone https://github.com/<utilisateur>/<depot>.git
cd <depot>/code
python3 opsh.py                  # mode interactif
python3 opsh.py example.opsh     # mode script
```

## Exemples (sorties réelles)

```
opsh> list
example.opsh  opsh.py
opsh> go ..
opsh> path
/tmp
opsh> say hello > f.txt
opsh> show f.txt
hello
opsh> show f.txt -> wc -l
1
opsh> nosuchcmd
opsh: commande introuvable : nosuchcmd
opsh> say $?
127
opsh> say "fichiers : $(list -> wc -l)"
fichiers : 4
opsh> sleep 10 &
[1] 4242
opsh> osinfo
Systèmes d'Exploitation -- UIR/ESIN
```

## Structure

```
code/opsh.py          le shell (classe Opsh)
code/example.opsh     script de démonstration (if / for / while)
code/.opshrc.example  exemple de fichier de démarrage
rapport.pdf            rapport (introduction, approche, difficultés, explication du code, résultats, liens avec le cours)
demo.mp4              vidéo de démonstration
```

## Fonctionnalités par jalon

| Jalon | État | Méthodes principales |
|---|---|---|
| 1 REPL + fork/exec/wait | fait | `repl`, `run_line`, `wait_for` |
| 2 Builtins, alias, redirections | fait | `parse_command`, `run_builtin`, `run_builtin_redirected` |
| 3 Pipes, `&`, signaux | fait | `split_pipes`, `run_pipeline`, `fork_pipeline`, `on_sigchld` |
| 4 Variables et expansion | fait | `get_var`, `expand`, `arith` |
| 5 `$(…)`, `.opshrc`, historique, TAB | fait | `capture`, `load_rc`, `setup_readline`, `completer` |
| 6 Mode script (+ jobs) | fait | `parse_block`, `run_nodes`, `run_script`, `builtin_fg` |

## Limites connues

- Pas de `Ctrl-Z` (arrêt de job) : `fg` / `bg` reprennent seulement les jobs lancés avec `&`.
- Pas de `&&`, `||`, `;` ni de globbing (`*.py`) géré par opsh lui-même.
- Les valeurs de variables contenant des guillemets ne sont pas ré-échappées.
- Pas de redirection de `stderr` (`2>`).

## Vidéo de démonstration

Voir `demo.mp4` à la racine du dépôt.
