# Performances de l'agent GHOST

L'agent publie ses propres mesures dans chaque battement de cœur (B8) :

| Attribut | Sens |
|---|---|
| `cpu_seconds` | temps CPU cumulé de l'agent |
| `cpu_percent` | CPU depuis le battement précédent, en pourcentage d'un cœur |
| `memory_mib` | mémoire tenue par l'environnement Go |
| `disk_mib` | taille de l'état de l'agent (file d'envoi, journal, quarantaine) |
| `collect_lag_seconds` | temps écoulé depuis la dernière collecte réussie |
| `oldest_pending_seconds` | âge de l'évènement le plus ancien en attente d'accusé de réception |
| `pending`, `sent`, `lost_*` | compteurs de la file d'envoi |

La console peut ainsi repérer un agent qui consomme trop ou qui prend du retard, sans outil de supervision à part.

## Mesures

### Linux

Mesures du 10 décembre 2026, agent 0.2.0 compilé sans cgo. Machine : 4 cœurs Intel Xeon à 2,1 GHz, 87 processus. L'agent fait la collecte Linux toutes les 30 s et surveille un dossier vide.

| Mesure | Valeur |
|---|---|
| Taille du programme | 11,7 Mo |
| Mémoire résidente (RSS) | 11,7 Mo au démarrage, 13,4 Mo après 95 s |
| CPU moyen | 0,04 s en 95 s, soit environ 0,04 % d'un cœur |
| Une collecte (processus, connexions, modules, tâches) | 4,0 ms, 1,5 Mo alloués (`BenchmarkCollect`) |
| Disque (état de l'agent) | 36 Kio |
| Retard de collecte | 30 s au plus, la période de collecte |

À reproduire sur un parc :
- `go test ./internal/linuxagent -bench Collect` mesure une collecte ;
- les battements de cœur donnent les mesures en continu.

### Windows

Les attributs du battement de cœur sont les mêmes sous Windows. Le tableau des mesures attend l'essai sur le poste Windows du labo (Reporté, non bloquant).

## Limites connues

- Une analyse complète planifiée (YARA sur `scan_roots`) consomme nettement plus de CPU pendant qu'elle tourne. Elle a lieu toutes les 24 h par défaut. Pour la mesurer, il faut un parc réel.
- La collecte Linux passe toutes les 30 s : un processus qui vit moins longtemps peut ne pas être vu. Une collecte par eBPF lèverait cette limite.
