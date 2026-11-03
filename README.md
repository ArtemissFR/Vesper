# SatelBoard

Application Windows locale de suivi d'activité pour administrateur système et réseau : journal des tâches Run/Build, check up des serveurs, tâches à faire, notes, statistiques et compte rendu.

Les données restent sur le poste, dans un coffre chiffré protégé par un mot de passe maître (Argon2id et AES-256-GCM). Seul le compte rendu Gemini, déclenché à la main, envoie des lignes du Journal à Google.

## Compiler pour Windows

Go 1.23 ou plus récent :

```
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-H windowsgui -s -w" -o SatelBoard.exe .
```

## Tester

```
go test .
```

## Organisation

- `main.go` : serveur local, lancement de la fenêtre Edge ou Chrome
- `vault.go` : coffre chiffré et sauvegardes
- `app.html` : interface complète, intégrée à l'exécutable
- `third/` : dépendances Go incluses (`golang.org/x/crypto` et `golang.org/x/sys`)
