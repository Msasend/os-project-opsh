#!/usr/bin/env python3
"""
opsh - un mini-shell écrit en Python (Systèmes d'Exploitation - UIR/ESIN)
=========================================================================
    python3 opsh.py                 mode interactif (prompt : opsh>)
    python3 opsh.py script.opsh     mode script (if / for / while)

Trajet d'une ligne de commande :
    lecture -> historique -> expansion ($VAR ${VAR} $? $! $$ $((..)) $(..) `..`)
    -> découpage sur '->' (notre pipe) -> pour chaque morceau : mots,
    redirections > >> < et & -> builtin ? sinon fork() + execvp()
    -> attente des enfants (sauf si &) -> stockage de $?
"""

import os
import re
import shlex
import signal
import sys

try:
    import readline          # flèches, historique, TAB (absent sur certaines plateformes)
except ImportError:
    readline = None

# --------------------------------------------------------------------- tables
# nom opsh -> vrai programme Linux (ce ne sont PAS des builtins : fork + exec)
ALIASES = {
    "list": "ls", "show": "cat", "copy": "cp", "move": "mv",
    "del": "rm", "newdir": "mkdir", "newfile": "touch",
}
# commandes exécutées DANS opsh (sans fork)
BUILTINS = ["go", "quit", "path", "say", "info", "past", "osinfo",
            "export", "jobs", "fg", "bg"]
HISTORY_FILE = os.path.expanduser("~/.opsh_history")
RC_FILE = os.path.expanduser("~/.opshrc")


class Opsh:
    def __init__(self, interactive=True):
        self.interactive = interactive
        self.vars = {}             # variables du shell (non exportées)
        self.last_status = 0       # $?
        self.last_bg_pid = 0       # $!
        self.history = []          # lignes tapées (commande past)
        self.jobs = {}             # n° -> {"pids", "left", "cmd"}
        self.next_job = 1

    # ============================================================ variables
    def get_var(self, name):
        if name == "?":
            return str(self.last_status)
        if name == "!":
            return str(self.last_bg_pid)
        if name == "$":
            return str(os.getpid())
        return self.vars.get(name, os.environ.get(name, ""))

    # ============================================================ expansion
    @staticmethod
    def matching_paren(s, start):
        """s[start] == '(' : renvoie l'index de la ')' correspondante."""
        depth = 0
        for j in range(start, len(s)):
            if s[j] == "(":
                depth += 1
            elif s[j] == ")":
                depth -= 1
                if depth == 0:
                    return j
        raise SyntaxError("parenthèse ')' manquante")

    def arith(self, expr):
        """Évalue une expression entière : + - * / % et parenthèses."""
        expr = re.sub(r"[A-Za-z_][A-Za-z0-9_]*",
                      lambda m: self.get_var(m.group(0)) or "0", expr)
        if not re.fullmatch(r"[0-9+\-*/%() ]*", expr):
            raise ValueError("expression arithmétique invalide")
        try:
            return str(eval(expr.replace("/", "//"), {"__builtins__": {}}, {}))
        except Exception:
            raise ValueError("expression arithmétique invalide")

    def expand(self, line):
        """Remplace chaque $... par sa valeur (pas dans les '...')."""
        out, i, quote = "", 0, None
        while i < len(line):
            c = line[i]
            if c == "\\" and quote != "'" and i + 1 < len(line):
                out += line[i:i + 2]            # on laisse shlex gérer \x
                i += 2
                continue
            if c in "'\"":
                if quote is None:
                    quote = c
                elif quote == c:
                    quote = None
                out += c
                i += 1
                continue
            if quote == "'":                    # rien ne s'étend dans '...'
                out += c
                i += 1
                continue
            if c == "`":                        # `commande`
                j = line.find("`", i + 1)
                if j < 0:
                    raise SyntaxError("backquote ` non fermé")
                out += self.capture(line[i + 1:j])
                i = j + 1
                continue
            if c != "$":
                out += c
                i += 1
                continue
            # ---- on est sur un $
            nxt = line[i + 1:i + 2]
            if line.startswith("$((", i):       # $((1+2))
                j = self.matching_paren(line, i + 1)
                if line[j - 1] == ")":
                    out += self.arith(line[i + 3:j - 1])
                    i = j + 1
                    continue
            if nxt == "(":                      # $(commande)
                j = self.matching_paren(line, i + 1)
                out += self.capture(line[i + 2:j])
                i = j + 1
            elif nxt == "{":                    # ${VAR}
                j = line.find("}", i)
                if j < 0:
                    raise SyntaxError("'}' manquante")
                out += self.get_var(line[i + 2:j])
                i = j + 1
            elif nxt and nxt in "?!$":          # $? $! $$
                out += self.get_var(nxt)
                i += 2
            else:
                m = re.match(r"[A-Za-z_][A-Za-z0-9_]*", line[i + 1:])
                if m:                           # $VAR
                    out += self.get_var(m.group(0))
                    i += 1 + len(m.group(0))
                else:                           # $ tout seul
                    out += "$"
                    i += 1
        return out

    def capture(self, cmdline):
        """Exécute cmdline dans un enfant opsh et renvoie sa sortie."""
        sys.stdout.flush()
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:                            # --- enfant
            code = 1
            try:
                os.close(r)
                os.dup2(w, 1)
                os.close(w)
                self.reset_signals()
                self.run_line(cmdline)
                code = self.last_status
            except SystemExit as e:
                code = e.code if isinstance(e.code, int) else 0
            except BaseException:
                code = 1
            finally:
                try:
                    sys.stdout.flush()
                finally:
                    os._exit(code)
        os.close(w)                             # --- parent : lit tout
        chunks = []
        while True:
            data = os.read(r, 4096)
            if not data:
                break
            chunks.append(data)
        os.close(r)
        os.waitpid(pid, 0)
        return b"".join(chunks).decode(errors="replace").rstrip("\n")

    # ============================================================ découpage
    @staticmethod
    def split_pipes(line):
        """Coupe sur '->' mais pas à l'intérieur des guillemets."""
        parts, cur, quote, i = [], "", None, 0
        while i < len(line):
            c = line[i]
            if c in "'\"":
                quote = None if quote == c else (c if quote is None else quote)
            if quote is None and line.startswith("->", i):
                parts.append(cur)
                cur, i = "", i + 2
                continue
            cur += c
            i += 1
        parts.append(cur)
        return [p.strip() for p in parts]

    @staticmethod
    def parse_command(text):
        """'say hi > f.txt &' -> (argv, infile, outfile, append, background)"""
        lex = shlex.shlex(text, posix=True, punctuation_chars="<>&")
        lex.whitespace_split = True
        tokens = list(lex)
        argv, infile, outfile, append, bg = [], None, None, False, False
        i = 0
        while i < len(tokens):
            t = tokens[i]
            if t in (">", ">>", "<"):
                if i + 1 >= len(tokens):
                    raise SyntaxError(f"fichier manquant après '{t}'")
                if t == "<":
                    infile = tokens[i + 1]
                else:
                    outfile, append = tokens[i + 1], t == ">>"
                i += 2
            elif t == "&":
                bg = True
                i += 1
            elif set(t) <= set("<>&"):
                raise SyntaxError(f"opérateur inconnu '{t}'")
            else:
                argv.append(t)
                i += 1
        if argv:
            argv[0] = ALIASES.get(argv[0], argv[0])   # list -> ls, ...
        return argv, infile, outfile, append, bg

    # ============================================================ une ligne
    def run_line(self, line):
        line = line.strip()
        if not line or line.startswith("#"):
            return
        try:
            line = self.expand(line)
            m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)=(.*)", line)
            if m:                                # VAR=valeur
                parts = shlex.split(m.group(2))
                self.vars[m.group(1)] = parts[0] if parts else ""
                if m.group(1) in os.environ:
                    os.environ[m.group(1)] = self.vars[m.group(1)]
                self.last_status = 0
                return
            commands = [self.parse_command(p) for p in self.split_pipes(line)]
        except (SyntaxError, ValueError) as e:
            print(f"opsh: erreur de syntaxe : {e}", file=sys.stderr)
            self.last_status = 2
            return
        if any(not c[0] for c in commands):
            print("opsh: erreur de syntaxe près de '->'", file=sys.stderr)
            self.last_status = 2
            return
        self.last_status = self.run_pipeline(commands, line)

    # ============================================================ builtins
    def run_builtin(self, argv):
        """Exécute un builtin ; renvoie son code de retour."""
        cmd, args = argv[0], argv[1:]
        if cmd == "go":
            target = args[0] if args else os.environ.get("HOME", "/")
            try:
                os.chdir(target)
                os.environ["PWD"] = os.getcwd()
            except OSError as e:
                print(f"go: {target}: {e.strerror}", file=sys.stderr)
                return 1
        elif cmd == "path":
            print(os.getcwd())
        elif cmd == "say":
            nl = True
            if args and args[0] == "-n":
                nl, args = False, args[1:]
            print(" ".join(args), end="\n" if nl else "")
        elif cmd == "osinfo":
            print("Systèmes d'Exploitation -- UIR/ESIN")
        elif cmd == "info":
            print("builtins : " + ", ".join(BUILTINS))
            print("alias    : " + ", ".join(f"{a}={b}" for a, b in ALIASES.items()))
            print("pipe     : ->      redirections : > >> <      arrière-plan : &")
        elif cmd == "past":
            for n, l in enumerate(self.history, 1):
                print(f"{n:5}  {l}")
        elif cmd == "export":
            if not args:
                for k, v in sorted(os.environ.items()):
                    print(f"{k}={v}")
            for a in args:
                name, eq, val = a.partition("=")
                if eq:
                    self.vars[name] = val
                os.environ[name] = self.vars.get(name, os.environ.get(name, ""))
        elif cmd == "jobs":
            for num, j in self.jobs.items():
                print(f"[{num}]  Running   {j['cmd']}")
        elif cmd == "fg":
            return self.builtin_fg(args)
        elif cmd == "bg":
            for num, j in self.jobs.items():
                if not args or num == int(args[0].lstrip("%")):
                    try:
                        os.killpg(j["pgid"], signal.SIGCONT)
                    except OSError:
                        pass
        elif cmd == "quit":
            self.save_history()
            code = int(args[0]) if args and args[0].lstrip("-").isdigit() else 0
            sys.stdout.flush()
            sys.exit(code)
        return 0

    def builtin_fg(self, args):
        try:
            num = int(args[0].lstrip("%")) if args else max(self.jobs, default=None)
        except ValueError:
            num = None
        if num not in self.jobs:
            print("fg: pas de tel job", file=sys.stderr)
            return 1
        job = self.jobs.pop(num)
        print(job["cmd"])
        sys.stdout.flush()
        has_tty = self.interactive and os.isatty(0)
        try:
            if has_tty:                  # le terminal (donc Ctrl-C) passe au job
                os.tcsetpgrp(0, job["pgid"])
            os.killpg(job["pgid"], signal.SIGCONT)
        except OSError:
            pass
        try:
            return self.wait_for(list(job["left"]))
        finally:
            if has_tty:                  # on reprend le terminal
                try:
                    os.tcsetpgrp(0, os.getpgrp())
                except OSError:
                    pass

    def run_builtin_redirected(self, argv, outfile, append):
        """Builtin exécuté dans le shell, avec > ou >> éventuel."""
        sys.stdout.flush()
        saved = os.dup(1)
        try:
            if outfile:
                flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if append else os.O_TRUNC)
                fd = os.open(outfile, flags, 0o644)
                os.dup2(fd, 1)
                os.close(fd)
            return self.run_builtin(argv)
        except OSError as e:
            print(f"opsh: {outfile}: {e.strerror}", file=sys.stderr)
            return 1
        finally:
            sys.stdout.flush()
            os.dup2(saved, 1)
            os.close(saved)

    # ============================================================ pipelines
    def run_pipeline(self, commands, text):
        background = commands[-1][4]
        # un seul builtin : il tourne dans le shell (go, quit, export...)
        if len(commands) == 1 and not background and commands[0][0][0] in BUILTINS:
            argv, _, outfile, append, _ = commands[0]
            return self.run_builtin_redirected(argv, outfile, append)
        pids = self.fork_pipeline(commands, background)
        if background:
            num = self.next_job
            self.next_job += 1
            self.jobs[num] = {"pids": list(pids), "left": set(pids), "pgid": pids[0],
                              "cmd": text.rstrip("& ")}
            self.last_bg_pid = pids[-1]
            if self.interactive:
                print(f"[{num}] {pids[-1]}")
            return 0
        return self.wait_for(pids)

    @staticmethod
    def reset_signals():
        for s in (signal.SIGINT, signal.SIGCHLD, signal.SIGTTOU, signal.SIGTTIN):
            signal.signal(s, signal.SIG_DFL)

    def fork_pipeline(self, commands, background):
        """Un fork par commande ; les enfants sont reliés par des pipes."""
        n = len(commands)
        pipes = [os.pipe() for _ in range(n - 1)]
        pids, pgid = [], 0
        sys.stdout.flush()
        for i, (argv, infile, outfile, append, _) in enumerate(commands):
            pid = os.fork()
            if pid == 0:                         # --- ENFANT
                try:
                    self.reset_signals()
                    if background:
                        os.setpgid(0, pgid)      # hors de portée de Ctrl-C
                    if i > 0:
                        os.dup2(pipes[i - 1][0], 0)
                    elif background and not infile:
                        os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
                    if i < n - 1:
                        os.dup2(pipes[i][1], 1)
                    for r, w in pipes:           # ferme tous les bouts de pipe
                        os.close(r)
                        os.close(w)
                    if infile:
                        fd = os.open(infile, os.O_RDONLY)
                        os.dup2(fd, 0)
                        os.close(fd)
                    if outfile:
                        flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if append else os.O_TRUNC)
                        fd = os.open(outfile, flags, 0o644)
                        os.dup2(fd, 1)
                        os.close(fd)
                except OSError as e:
                    print(f"opsh: {e.filename}: {e.strerror}", file=sys.stderr)
                    os._exit(1)
                if argv[0] in BUILTINS:          # builtin dans un pipeline
                    try:
                        code = self.run_builtin(argv)
                    except SystemExit as e:
                        code = e.code if isinstance(e.code, int) else 0
                    sys.stdout.flush()
                    os._exit(code)
                try:
                    os.execvp(argv[0], argv)     # devient le vrai programme
                except FileNotFoundError:
                    print(f"opsh: commande introuvable : {argv[0]}", file=sys.stderr)
                    os._exit(127)
                except OSError as e:
                    print(f"opsh: {argv[0]}: {e.strerror}", file=sys.stderr)
                    os._exit(126)
            # --- PARENT
            if background:
                pgid = pgid or pid
                try:
                    os.setpgid(pid, pgid)
                except OSError:
                    pass
            pids.append(pid)
        for r, w in pipes:                       # le parent n'en a plus besoin
            os.close(r)
            os.close(w)
        return pids

    def wait_for(self, pids):
        """Attend les enfants au premier plan ; renvoie le statut du DERNIER."""
        old = signal.signal(signal.SIGINT, signal.SIG_IGN)   # Ctrl-C tue l'enfant, pas opsh
        status = 0
        try:
            for pid in pids:
                try:
                    _, st = os.waitpid(pid, 0)
                except ChildProcessError:
                    continue
                status = os.waitstatus_to_exitcode(st)
                if status < 0:                   # tué par le signal N -> 128+N
                    if -status == signal.SIGINT:
                        print()
                    status = 128 - status
        finally:
            signal.signal(signal.SIGINT, old)
        return status

    def on_sigchld(self, signum, frame):
        """Récolte les jobs en arrière-plan terminés (pas de zombies)."""
        for num, job in list(self.jobs.items()):
            for pid in list(job["left"]):
                try:
                    r, _ = os.waitpid(pid, os.WNOHANG)
                except ChildProcessError:
                    r = pid
                if r == pid:
                    job["left"].discard(pid)
            if not job["left"]:
                self.jobs.pop(num, None)
                if self.interactive:
                    print(f"\n[{num}]+  Terminé   {job['cmd']}")

    # ============================================================ historique / TAB
    def setup_readline(self):
        if not readline:
            return
        try:
            readline.read_history_file(HISTORY_FILE)
        except OSError:
            pass
        for i in range(1, readline.get_current_history_length() + 1):
            self.history.append(readline.get_history_item(i))
        readline.set_completer_delims(" \t\n")
        readline.set_completer(self.completer)
        if "libedit" in (readline.__doc__ or ""):    # macOS : syntaxe différente
            readline.parse_and_bind("bind ^I rl_complete")
        else:
            readline.parse_and_bind("tab: complete")

    def save_history(self):
        if readline and self.interactive:
            try:
                readline.write_history_file(HISTORY_FILE)
            except OSError:
                pass

    def completer(self, text, state):
        import glob
        buf = readline.get_line_buffer()[:readline.get_begidx()]
        first_word = buf.strip() == "" or buf.rstrip().endswith("->")
        if first_word:                           # nom de commande
            names = set(BUILTINS) | set(ALIASES)
            for d in os.environ.get("PATH", "").split(":"):
                try:
                    names.update(os.listdir(d))
                except OSError:
                    pass
            matches = sorted(n for n in names if n.startswith(text))
        else:                                    # nom de fichier
            matches = [m + "/" if os.path.isdir(m) else m
                       for m in sorted(glob.glob(text + "*"))]
        return matches[state] if state < len(matches) else None

    def load_rc(self):
        if os.path.exists(RC_FILE):
            with open(RC_FILE) as f:
                for l in f:
                    self.run_line(l)

    # ============================================================ REPL
    def repl(self):
        signal.signal(signal.SIGCHLD, self.on_sigchld)
        signal.signal(signal.SIGTTOU, signal.SIG_IGN)
        self.setup_readline()
        self.load_rc()
        while True:
            try:
                line = input("opsh> ")
            except KeyboardInterrupt:            # Ctrl-C au prompt : nouvelle ligne
                print()
                continue
            except EOFError:                     # Ctrl-D : comme quit
                print()
                break
            if line.strip():
                self.history.append(line)
            self.run_line(line)
        self.save_history()

    # ============================================================ mode script
    def parse_block(self, lines, i, ends):
        """Transforme des lignes en arbre de noeuds jusqu'à un mot de fin."""
        nodes = []
        while i < len(lines):
            line = lines[i]
            word = line.split()[0] if line else ""
            if word in ends:
                return nodes, i
            if word == "if":
                cond = line[2:].strip()
                then_part, i = self.parse_block(lines, i + 1, ("else", "fi"))
                else_part = []
                if i < len(lines) and lines[i] == "else":
                    else_part, i = self.parse_block(lines, i + 1, ("fi",))
                nodes.append(("if", cond, then_part, else_part))
            elif word == "for":
                parts = line.split()
                body, i = self.parse_block(lines, i + 1, ("done",))
                nodes.append(("for", parts[1], " ".join(parts[3:]), body))
            elif word == "while":
                body, i = self.parse_block(lines, i + 1, ("done",))
                nodes.append(("while", line[5:].strip(), body))
            else:
                nodes.append(("cmd", line))
            i += 1
        return nodes, i

    def run_nodes(self, nodes):
        for node in nodes:
            kind = node[0]
            if kind == "cmd":
                self.run_line(node[1])
            elif kind == "if":
                self.run_line(node[1])
                self.run_nodes(node[2] if self.last_status == 0 else node[3])
            elif kind == "for":
                for value in shlex.split(self.expand(node[2])):
                    self.vars[node[1]] = value
                    self.run_nodes(node[3])
            elif kind == "while":
                while True:
                    self.run_line(node[1])
                    if self.last_status != 0:
                        break
                    self.run_nodes(node[2])

    def run_script(self, path):
        try:
            with open(path) as f:
                raw = f.read().splitlines()
        except OSError as e:
            print(f"opsh: {path}: {e.strerror}", file=sys.stderr)
            return 127
        lines = []
        for l in raw:
            l = l.strip()
            if not l or l.startswith("#") or l in ("then", "do"):
                continue
            l = re.sub(r";\s*(then|do)$", "", l)   # 'if ...; then' -> 'if ...'
            lines.append(l)
        nodes, _ = self.parse_block(lines, 0, ())
        self.run_nodes(nodes)
        return self.last_status


def main():
    if len(sys.argv) > 1:
        shell = Opsh(interactive=False)
        try:
            code = shell.run_script(sys.argv[1])
        except SystemExit as e:
            code = e.code or 0
        sys.exit(code)
    Opsh().repl()


if __name__ == "__main__":
    main()
