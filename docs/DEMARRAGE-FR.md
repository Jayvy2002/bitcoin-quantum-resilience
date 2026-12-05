# Démarrage — Bitcoin Quantum Resilience

Projet indépendant de recherche sur les signatures post-quantiques pour Bitcoin. Le but n'est pas de créer une monnaie, ni de modifier le réseau actuel, mais de produire des résultats reproductibles et une proposition vérifiable par la communauté. La sécurité doit être défendable à partir d'hypothèses publiques et de vérifications indépendantes, sans devoir faire confiance à une institution. Les signatures par hachage constituent la piste prioritaire, pas un choix définitif.

## Première mission

Lire README, AGENTS, CHARTER, THREAT_MODEL, ROADMAP et SOURCES. Exécuter les tâches R01 puis R02 : figer les versions des sources primaires, vérifier les hypothèses et établir les budgets de sécurité multi-utilisateurs. En parallèle, préparer les reproductions R03/R04 à partir de versions explicitement figées. Ne pas modifier Bitcoin Core avant validation de R08/R09. Ne pas produire de cryptographie destinée à protéger des fonds réels.

## Prompt de lancement pour un agent de recherche

> Tu travailles sur Bitcoin Quantum Resilience. Lis les règles du dépôt, puis réalise R01 avec des preuves et des références versionnées. Distingue les faits vérifiés, les hypothèses et les questions ouvertes. Identifie précisément ce que les travaux existants démontrent ou ne démontrent pas. Prépare une proposition de plan pour R02 et des critères de validation indépendants. Travaille par PR ciblée, exécute les tests locaux et présente les résultats et limites. N'invente aucun benchmark ni aucune preuve. Ne choisis pas de primitive finale et ne modifie pas les règles de consensus. Utilise exclusivement des données synthétiques et des réseaux locaux isolés. Aucun déploiement ni fusion autonome de modifications cryptographiques ou de consensus.

## Publication GitHub

Ce dépôt contient un historique Git initial. Si aucun dépôt distant n'existe, depuis la racine et avec GitHub CLI authentifié : `bash scripts/publish-github.sh --private`. Pour un dépôt public, choisir explicitement `--public`. Le script refuse de modifier un remote origin existant. La visibilité et la licence MIT proposées restent à vérifier par le propriétaire avant publication.
