# Liste complète des outils rdbg

Référence de toutes les commandes et fonctions de rdbg : interface graphique (GUI), console, CLI, scripts/plugins et outils MCP.

## 1. Les deux applications GUI

| Application | Mode | Ce qu'elle fait |
|---|---|---|
| `rdbg-gui-static.exe` | Analyse statique | Ouvre un fichier PE sans l'exécuter. Tous les onglets d'analyse, la console et le serveur MCP. |
| `rdbg-gui-runtime.exe` | Débogage en direct | Lance ou attache un processus, contrôle l'exécution, breakpoints, registres, mémoire, sécurité, consoles. |

Options utiles : `--open <fichier>`, `--tab <nom>`, `--settings [--settings-tab <events|engine|exceptions|disassembler|interface|fonts|shortcuts|theme>]`, `--no-mcp`. Le serveur MCP TCP démarre sur `127.0.0.1:7777` (variable `RDBG_MCP_ADDR`).

## 2. Onglets de l'interface (vues principales)

| Onglet | À quoi il sert |
|---|---|
| Disassembly | Désassemblage x86/x64 avec adresses, octets, flèches de saut, labels, commentaires, bookmarks. Clic droit : Run to here (F4), Hex edit, Ajouter bookmark, etc. |
| CPU | Vue registres, drapeaux, pile et instructions autour de RIP. |
| Functions | Liste des fonctions découvertes (point d'entrée, exports, cibles d'appel). |
| Decompiler | Pseudo-code C généré par le moteur natif (Ghidra Sleigh intégré), avec noms de symboles. |
| Control Flow | Graphe de flot de contrôle (blocs et arêtes), déplaçable et zoomable. |
| Call Graph | Graphe des appels depuis une fonction. |
| References | Références croisées (xrefs) du code et des données. |
| SEH | Candidats de gestionnaires d'exceptions sur la pile live. |
| Symbols | Symboles des imports/exports, modules chargés, PDB, labels et commentaires. |
| Script / Plugins | Édition, exécution, activation et création de fichiers `.rdbg`. |
| Searchers | Recherche : ASCII, Wide, Hex, Assembly, ROP, Value, CodeRefs, Magic. |
| Hex | Vue hexadécimale statique ou live, recherche hex, écriture, patch réversible, snapshots et diff mémoire. |
| Imports / Exports / Sections / File Info | Informations PE : imports, exports, sections (entropie, permissions), en-têtes, drapeaux, PDB. |
| IOCs | Indicateurs extraits (URL, IP, domaine, chemin, registre). |
| Binary Diff | Comparaison de deux PE : fonctions ajoutées, supprimées, modifiées. |
| Security | Gardes anti-BSOD, moniteur d'injection, menaces mémoire, traceur MessageBox, input/focus. |

Panneaux du bas : Breakpoints, Patches, Watch, Bookmarks, API Calls, Coverage, Trace, Maps, Modules, Symbols, Threads, History, Diagnostics, MCP, Console. Une vue centrale peut aussi être ancrée sur n'importe quel côté (dock).

## 3. Outils de l'interface

| Outil | Utilisation |
|---|---|
| Barre de chemin | Choisir un PE. En statique : chargement. En runtime : chemin de lancement. |
| Launch Debug / Continue / Stop | Lancer, reprendre ou arrêter le débogage. |
| Étapes | Step into, step over, step out, run to cursor, run to user code, break now. |
| Go to (Ctrl+G) | Aller à une adresse ou expression. |
| Calculator (Ctrl+Shift+C) | Convertisseur hex/décimal/binaire/octal avec calcul. |
| Assemble (Espace) | Écrire une instruction assembleur à l'adresse du curseur (option garder la taille, remplir de NOP). |
| Command palette (Ctrl+P / Ctrl+K) | Accès rapide à toutes les actions. |
| Favorites | Menu des onglets, panneaux, adresses, commandes et actions script ajoutés en favori. |
| Settings | Événements, moteur, exceptions, désassembleur, interface, polices, raccourcis, thème. |
| PDB | Téléchargement depuis le serveur Microsoft ou chargement d'un PDB local. |
| Notifications | Messages en bas à droite (info, succès, avertissement, erreur). |
| Overlay IA / MCP | Affiche l'outil MCP en cours et verrouille l'entrée pendant son exécution. |

Raccourcis par défaut : F1 aide, F2 breakpoint, F3 breakpoint suivant, F4 run to cursor, F5 décompile, F7/F8/F9 step into/over/continue, Ctrl+F9 until return, X xrefs, G CFG, H hex, M maps, B breakpoints, C CPU, D disassembly, Ctrl+Z/Ctrl+Y annuler/refaire un patch, Ctrl+D bookmark, `;` commentaire, `:` label.

## 4. Console GUI et REPL CLI

Les commandes de la console fonctionnent aussi dans le REPL `rdbg debug <exe>`.

### Fichier, session, navigation

| Commande | Utilisation |
|---|---|
| `open <chemin>` | Charger un PE en analyse statique. |
| `launch <exe> [args...]` | Lancer un exécutable sous le débogueur. |
| `attach <pid>` | S'attacher à un processus en cours. |
| `goto 0xADDR` | Déplacer le curseur (adresse par défaut de disasm, decompile, hex, write...). |
| `tab <nom>` / `bottom <panneau>` | Changer d'onglet central ou de panneau bas. |
| `clear` / `cls` | Vider la console. |
| `help` | Lister l'aide. |
| `settings [events\|engine\|exceptions\|disassembler\|interface\|fonts\|shortcuts\|theme]` | Ouvrir les préférences. |
| `font [taille_ui taille_mono [police_ui police_mono]]` | Lire ou régler les polices. |
| `shortcut [list \| set <action> <touches> \| reset]` | Gérer les raccourcis clavier. |
| `plugin <nom> [action]` / `script <nom> [action]` | Exécuter un plugin ou script `.rdbg`. |
| `reload` / `sleep <ms>` / `log <texte>` | Recharger scripts/plugins, attendre, écrire une ligne. |
| `cmd <commande>` | Exécuter une commande de console. |
| `mcp <outil> [json]` | Appeler n'importe quel outil MCP. |

### Exécution (runtime)

| Commande | Utilisation |
|---|---|
| `c` / `continue` | Continuer l'exécution. |
| `breaknow` / `break` | Mettre le processus en pause. |
| `si` / `so` / `sout` | Step into, step over, step out. |
| `sb` / `stepback` | Reculer d'une instruction (via la trace). |
| `untilret` | Exécuter jusqu'au retour de la fonction. |
| `untilsyscall` | Exécuter jusqu'au prochain appel système. |
| `runtouser` | Exécuter jusqu'au code utilisateur. |
| `runtocursor <addr>` | Exécuter jusqu'à l'adresse. |
| `setrip <addr>` | Modifier RIP. |
| `refresh` | Rafraîchir l'état (registres, modules, threads). |
| `restart` | Relancer le processus. |
| `detach` / `stop` | Se détacher / tuer le processus. |

### Vues et analyse

| Commande | Utilisation |
|---|---|
| `regs [frame]` | Afficher les registres (ou ceux d'une frame de la pile d'appel). |
| `bt` / `stack` | Pile d'appel / contenu de la pile. |
| `modules` / `threads` / `maps` | Modules chargés, threads, carte mémoire. |
| `disasm [addr] [n]` | Désassembler n instructions. |
| `decompile [addr]` | Décompiler la fonction. |
| `cfg [addr]` | Construire le graphe de flot. |
| `callgraph [addr]` | Construire le graphe des appels. |
| `refs [addr]` | Références croisées. |
| `functions` | Lister les fonctions découvertes. |
| `symbols` | Lister les symboles (imports/exports, modules, PDB, labels). |
| `info` / `sections` / `imports` / `exports` / `strings [len]` / `iocs` | Inspection PE statique. |
| `seh` | Candidats SEH sur la pile live. |
| `eval <expr>` / `e <expr>` | Évaluer une expression live (registres, `[rsp+8]`, `dword [addr]`, `0x10+4`). |
| `e dbg.trace=true\|false`, `e dbg.cov=true\|false` | Activer/désactiver trace et couverture. |
| `calc <expr>` | Calculatrice hex/décimal/binaire/octal. |
| `search <ascii\|wide\|hex\|asm\|rop\|value\|coderefs\|magic> <requête>` | Recherche dans le PE ou la mémoire live. |
| `hex [addr] [len]` | Dump hexadécimal. |
| `write <octets hex>` | Écrire des octets à l'adresse du curseur. |
| `bindiff <autre_pe>` ou `bindiff <ancien> <nouveau>` | Comparer deux PE. |
| `patch1337 <pe> <patch.1337> <sortie>` | Appliquer un patch `.1337` à un PE. |
| `iocs-live` | Scanner la mémoire live (voir aussi `threats`). |
| `dump <fichier.dmp>` / `minidump <fichier.dmp>` | Sauvegarder un minidump. |
| `pdb [auto\|fichier.pdb]` | Charger le PDB (auto = téléchargement). |

### Breakpoints et threads

| Commande | Utilisation |
|---|---|
| `bp <addr\|module!api>` | Breakpoint logiciel (INT3). |
| `bph <addr\|module!api> [slot] [taille]` | Breakpoint matériel (DR0-DR3). |
| `bpm <addr\|module!api> [taille]` | Breakpoint mémoire (PAGE_GUARD). |
| `bl` | Lister les breakpoints. |
| `bc [id\|addr]` | Supprimer un ou tous les breakpoints. |
| `bd <id\|addr>` / `be <id\|addr>` | Désactiver / activer. |
| `bpc <id\|addr> [expr]` | Condition (ex. `rax==0`, `[rsp+8]!=0`, `hit==3`). |
| `bpskip <id\|addr> <n>` | Ignorer les n premiers passages. |
| `select <tid>` / `suspend <tid>` / `resume <tid>` / `kill <tid>` | Choisir, suspendre, reprendre ou tuer un thread. |
| `loadlib <chemin.dll>` / `freelib <module>` | Charger ou décharger une DLL dans la cible. |

### Hooks, patches, notes et surveillance

| Commande | Utilisation |
|---|---|
| `hook <addr\|module!api> [nom]` | Poser un hook qui journalise les appels (arguments) et continue. |
| `hook list \| hook remove <cible\|nom> \| hook clear` | Gérer les hooks. |
| `addr <addr\|module!api>` | Résoudre une adresse ou une API. |
| `patch [list\|import <f> \|export <f> \|revert [i] \|redo [i]]` | Gérer les patchs live réversibles. |
| `guards` / `guards-revert` | Gardes anti-BSOD (arrêt, extinction, erreur fatale) et retrait. |
| `watch [list\|add <expr>\|remove <i>\|clear]` | Expressions surveillées. |
| `coverage [start\|stop\|clear\|list]` | Couverture de code. |
| `trace [on\|off\|clear\|list]` | Trace d'instructions. |
| `events` / `diagnostics [list\|clear\|<type>] [texte]` | Journal des événements de débogage. |
| `notify <texte>`, `notify push <niveau> <texte>`, `notify list\|clear` | Notifications GUI. |
| `snapshot` / `snap [save <nom> [addr] [taille]\|list\|diff <nom>\|remove <nom>\|clear]` | Snapshots mémoire et diff. |
| `apitrace` / `api [on\|off\|list\|clear]` | Trace des appels d'API importées avec arguments. |
| `label [addr [texte]]` / `comment [addr [texte]]` | Labels et commentaires persistants par cible. |
| `bookmark` / `bm [list\|<addr> [couleur] [texte]\|remove <addr>\|clear]` | Bookmarks colorés persistants. |
| `threats [list\|apply <addr> <hex>\|revert [i]]` | Menaces mémoire et patchs réversibles. |
| `input` | Vérifier l'état clavier/focus de la cible. |

## 5. Ligne de commande (CLI)

| Commande | Utilisation |
|---|---|
| `rdbg info\|flags\|sections\|imports\|exports\|strings\|iocs\|hex\|disasm\|decompile\|rop\|magic <fichier>` | Analyse statique rapide d'un PE. |
| `rdbg bindiff <ancien> <nouveau>` | Diff de deux PE. |
| `rdbg patch-apply <pe> <patch.1337> <sortie>` | Appliquer un patch `.1337`. |
| `rdbg debug <exe>` | REPL de débogage live, démarre aussi le serveur MCP TCP. |
| `rdbg debug-tls <exe>` | Même chose avec `SSLKEYLOGFILE` pour capturer les clés TLS. |
| `rdbg mcp` / `rdbg --headless` | Serveur MCP stdio (JSON-RPC). |
| `rdbg mcp-tcp [adresse]` | Serveur MCP TCP headless (défaut `127.0.0.1:7777`). |
| `rdbg script <fichier.rdbg> [action]` | Exécuter un script headless. |
| `rdbg script list <fichier.rdbg>` | Lister les métadonnées et actions d'un script. |
| `rdbg script run <fichier.rdbg> [action]` | Variante explicite de l'exécution. |
| `rdbg script <nom> [action]` | Chercher `<nom>.rdbg` dans `scripts/` ou `plugins/`. |

## 6. Scripts et plugins `.rdbg`

Format : `@name`, `@version`, `@description`, `@disabled`, blocs `@action <libellé>` et bloc par défaut `@script`. Fichiers dans `scripts/` et `plugins/`. Ils acceptent toutes les commandes de console (section 4) plus :

| Commande | Utilisation |
|---|---|
| `open <chemin>` / `launch <exe>` / `attach <pid>` | Charger, lancer ou attacher. |
| `goto 0xADDR` | Fixer le curseur pour les commandes suivantes. |
| `search <mode> <requête>` | Recherche (ascii, wide, hex, asm, rop, value, magic, coderefs). |
| `decompile` | Décompiler au curseur. |
| `cmd <commande>` | Exécuter une commande de console. |
| `mcp <outil> [json]` | Appeler un outil MCP. |
| `plugin` / `script <nom> [action]` | Imbriquer un autre script (profondeur max 8). |
| `log <texte>` / `sleep <ms>` / `help` | Journaliser, attendre, aide. |
| `script-list <fichier>` | Lister les actions d'un script. |
| `pdb [auto\|fichier]` | Charger le PDB. |
| `tab`, `bottom`, `settings`, `reload`, `favorite` | Commandes GUI (ignorées en mode headless). |

## 7. Outils MCP

Serveur MCP intégré à la GUI et au CLI (`rdbg mcp`, `rdbg mcp-tcp`, `rdbg debug`, GUI auto-start). Chaque outil s'appelle aussi par `mcp <outil> {json}` dans la console, le CLI et les scripts.

### Analyse statique

| Outil | Paramètres | Rôle |
|---|---|---|
| `pe_open` | `path` | Charger un PE. |
| `pe_info` | `path` | En-têtes, drapeaux, sections, PDB. |
| `pe_imports` | `path` | DLL et fonctions importées. |
| `pe_exports` | `path`, `limit` | Fonctions exportées. |
| `pe_strings` | `path`, `min_len`, `limit` | Chaînes ASCII et UTF-16. |
| `pe_iocs` | `path` | Indicateurs (URL, IP, domaine, chemins, registre). |
| `pe_bindiff` | `path_a`, `path_b`, `limit` | Diff de fonctions entre deux PE. |
| `patch_apply_1337` | `pe_path`, `patch_path`, `out_path` | Appliquer un patch `.1337` à un PE. |
| `disassemble` | `address`, `count` | Désassembler. |
| `decompile` | `address`, `name` | Pseudo-code C. |
| `cfg` | `address` | Graphe de flot. |
| `callgraph` | `address` | Graphe des appels. |
| `references` | `address`, `count` | Références croisées. |
| `functions` | `path` | Découvrir les fonctions. |
| `seh` | — | Candidats SEH sur la pile. |
| `symbols` | `path` | Symboles, labels et commentaires. |
| `search` | `mode`, `query` | Recherche (ascii, wide, hex, asm, rop, value, magic, coderefs). |
| `calc` | `expr` | Calculatrice hex/décimal/binaire/octal. |
| `memory_read` | `address`, `size` | Dump hex (statique ou live). |
| `memory_write` | `address`, `data` | Écrire des octets en mémoire live (patch suivi). |

### Débogage et exécution

| Outil | Paramètres | Rôle |
|---|---|---|
| `debug_launch` | `exe_path`, `args`, `tls_keylog` | Lancer sous le débogueur. |
| `debug_attach` | `pid` | S'attacher à un processus. |
| `debug_control` | `action`, `address` | continue, break_now, step_into, step_over, step_out, step_back, until_return, until_syscall, run_to_user_code, run_to_cursor, set_rip, refresh, restart, detach, stop. |
| `debug_state` | `view`, `frame` | registers, callstack, stack, modules, threads, maps, breakpoints. |
| `debug_bp_add` | `address`, `kind`, `slot`, `size`, `condition`, `skip` | Ajouter un breakpoint (software, hardware, memory). |
| `debug_bp_list` | — | Lister les breakpoints. |
| `debug_bp_remove` | `id`, `address` | Supprimer. |
| `debug_bp_toggle` | `id`, `address`, `enabled`, `condition`, `skip` | Activer, désactiver, conditionner, ignorer des passages. |
| `debug_eval` | `expr` | Évaluer une expression live. |
| `debug_thread` | `action`, `tid` | list, select, suspend, resume, kill. |
| `debug_module` | `action`, `path`, `module` | list, load, unload. |
| `debug_pdb` | `action`, `path`, `pdb_path` | download, load. |
| `debug_minidump` | `out_path`, `full_memory` | Sauvegarder un minidump. |

### Patchs, notes, surveillance

| Outil | Paramètres | Rôle |
|---|---|---|
| `debug_patch` | `action`, `path`, `out_path`, `index` | list, import, export, revert, redo. |
| `debug_annotation` | `action`, `address`, `text` | list, set_label, remove_label, set_comment, remove_comment. |
| `debug_bookmark` | `action`, `address`, `text`, `color` | list, set, remove, clear. |
| `debug_watch` | `action`, `expr`, `index` | list, add, remove, clear. |
| `debug_snapshot` | `action`, `name`, `address`, `size` | save, list, diff, remove, clear. |
| `debug_coverage` | `action` | start, stop, clear, list. |
| `debug_trace` | `action` | enable, disable, clear, list. |
| `debug_api` | `action` | Trace des API : on, off, list, clear. |
| `debug_hook` | `action`, `target`, `name` | add, remove, list, clear, resolve. |
| `debug_events` | `action`, `kind`, `query`, `limit` | Journal de diagnostic : list, clear. |
| `debug_notify` | `action`, `message`, `level` | Notifications : push, list, clear. |

### Sécurité et réglages

| Outil | Paramètres | Rôle |
|---|---|---|
| `debug_security` | `action`, `address`, `data`, `index` | anti_bsod, revert_anti_bsod, live_injection, memory_threats, threats_list, threats_apply, threats_revert, input_tracer. |
| `debug_fonts` | `action`, `ui_family`, `mono_family`, `ui_size`, `mono_size` | get / set des polices. |
| `debug_shortcuts` | `action`, `shortcut`, `keys` | get / set / reset des raccourcis. |

## 8. Fichiers persistants

| Élément | Emplacement |
|---|---|
| Réglages GUI | `settings.json` |
| Favoris | fichier de favoris du projet |
| Labels / commentaires | `annotations/<nom>_<hash>.txt` |
| Bookmarks | `bookmarks/<nom>_<hash>.txt` |
| Plugins / scripts | `plugins/*.rdbg`, `scripts/*.rdbg` |
| Cache PDB | `%LOCALAPPDATA%\rdbg\symbols` |
| Décompilateur natif | `decompiler/rdbg_decomp.exe` |
