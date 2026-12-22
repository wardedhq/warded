// French strings for page.js, keyed by the English text. Loaded by fr/index.html only.
window.WARD_I18N = {
  // chapter rail
  "Warded": "Warded",
  "The problem": "Le problème",
  "Use cases": "Cas d'usage",
  "Walkthroughs": "Scénarios",
  "How it works": "Fonctionnement",
  "Try it": "Essayer",
  "Proof": "Preuves",
  "Integrations": "Intégrations",
  "Open by design": "Ouvert par conception",

  // copy button
  "copy": "copier",
  "copied": "copié",
  "select ↖": "sélectionner ↖",

  // integrations map
  "Available": "Disponible",
  "In progress": "En cours",
  "Planned": "Prévu",
  "Specification warded/0.8": "Spécification warded/0.8",
  "Six RFCs and thirteen recorded design decisions: identity, delegation and revocation, agreements, negotiation, canonical JSON and signatures, resource requests.":
    "Six RFC et treize décisions d'architecture consignées : identité, délégation et révocation, accords, négociation, JSON canonique et signatures, requêtes sur ressources.",
  "Available now · CC-BY-4.0": "Disponible · CC-BY-4.0",
  "Go reference verifier": "Vérificateur de référence en Go",
  "A library and the warded-verify command, standard library only. Verifies agreements, negotiations, key event logs and agent requests.":
    "Une bibliothèque et la commande warded-verify, sans autre dépendance que la bibliothèque standard. Vérifie accords, négociations, journaux d'événements de clés et requêtes d'agents.",
  "Available now · Apache-2.0": "Disponible · Apache-2.0",
  "TypeScript verifier": "Vérificateur TypeScript",
  "Written from the specification alone, without reading the Go code. Runs on Node.js 24 with no dependencies.":
    "Écrit à partir de la seule spécification, sans lire le code Go. Tourne sur Node.js 24, sans dépendance.",
  "Shared test vectors": "Vecteurs de test partagés",
  "1644 positive, negative and adversarial cases. CI fails unless both verifiers agree with each other and with the expected result.":
    "1644 cas positifs, négatifs et adverses. La CI échoue si les deux vérificateurs ne s'accordent pas entre eux et avec le résultat attendu.",
  "Available now · CC0": "Disponible · CC0",
  "warded-mcp enforcement": "Contrôle dans warded-mcp",
  "The first resource server: before reading chats or sending a message, it checks the agent's signed request against the owner's grant, on top of its own policy and human confirmation. One command revokes an agent.":
    "Le premier serveur de ressources : avant de lire des conversations ou d'envoyer un message, il vérifie la requête signée de l'agent contre l'autorisation du propriétaire, en plus de sa propre politique et de la confirmation humaine. Une seule commande révoque un agent.",
  "Merged, off by default · completes milestone M5": "Intégré, désactivé par défaut · termine le jalon M5",
  "MCP adapter": "Adaptateur MCP",
  "The same check, packaged for any MCP server: the request travels in the tool call metadata, the adapter verifies it and hands your server a decision.":
    "Le même contrôle, prêt pour n'importe quel serveur MCP : la requête voyage dans les métadonnées de l'appel d'outil, l'adaptateur la vérifie et transmet une décision à votre serveur.",
  "Planned · SDKs and interoperability": "Prévu · SDK et interopérabilité",
  "HTTP adapter": "Adaptateur HTTP",
  "Middleware that verifies a signed Warded request carried with an HTTP call, so a web API gets the same per-call authority as an MCP tool.":
    "Un middleware qui vérifie une requête Warded signée jointe à un appel HTTP : une API web obtient la même autorité par appel qu'un outil MCP.",
  "Go SDK": "SDK Go",
  "Create, sign and assemble delegations, consents, requests and statuses, with the reference verifier underneath.":
    "Créer, signer et assembler délégations, consentements, requêtes et statuts, avec le vérificateur de référence en dessous.",
  "TypeScript SDK": "SDK TypeScript",
  "The same building blocks for Node.js, browsers and agent frameworks, on top of the clean-room verifier.":
    "Les mêmes briques pour Node.js, les navigateurs et les frameworks d'agents, sur le vérificateur indépendant.",
  "Evidence and receipts": "Preuves et reçus",
  "Signed lifecycle events, receipts of executed operations and agreement history, so the past stays provable after a revocation.":
    "Événements de cycle de vie signés, reçus des opérations exécutées et historique des accords : le passé reste prouvable après une révocation.",
  "Planned · evidence and lifecycle": "Prévu · preuves et cycle de vie",
  "Agents in negotiations": "Agents dans les négociations",
  "A negotiation-scoped delegation, so an agent can propose, invite and reject for its principal, not only consent.":
    "Une délégation limitée à une négociation : un agent peut proposer, inviter et refuser pour son mandant, pas seulement consentir.",
  "Planned · milestone M3.1": "Prévu · jalon M3.1",
  "Agreement continuity": "Continuité des accords",
  "An agreement keeps its identity when the protocol version changes. Its parties carry it forward with an amendment, signed under the new rules, and the evidence keeps the earlier versions unchanged.":
    "Un accord garde son identité quand la version du protocole change. Ses parties le reconduisent par un avenant, signé selon les nouvelles règles, et la preuve conserve les versions antérieures sans les modifier.",
  "Available now · milestone M6": "Disponible · jalon M6",
  "Witness checkpoints": "Points de contrôle témoins",
  "Optional witnesses that bound how old the key events behind a result may be, so a withheld rotation cannot hide for long.":
    "Des témoins facultatifs qui bornent l'âge des événements de clés derrière un résultat : une rotation dissimulée ne peut pas rester cachée longtemps.",
  "Available now · milestones M2b.1 and M6": "Disponible · jalons M2b.1 et M6",
  "Key snapshots": "Instantanés de clés",
  "A verifier can add the key history it already holds, or a snapshot it made itself, so a long history does not have to travel with every piece of evidence.":
    "Un vérificateur peut ajouter l'historique de clés qu'il détient déjà, ou un instantané qu'il a produit lui-même : un long historique n'a plus à accompagner chaque preuve.",
  "Optional shared registries": "Registres partagés facultatifs",
  "Revocation and agreement registries with inclusion proofs, for those who want a common place to publish. The protocol keeps working without them.":
    "Des registres de révocations et d'accords avec preuves d'inclusion, pour qui veut un lieu commun de publication. Le protocole fonctionne sans eux.",
  "Planned, optional · network integration": "Prévu, facultatif · intégration réseau",

  // playground: agent request
  "Alice's agent sends “See you at 3” to Bob": "L'agent d'Alice envoie « À 15 h » à Bob",
  "grant msg.send · chat with Bob · until 2026-12-17 · request lifetime 5 min":
    "autorisation msg.send · conversation avec Bob · jusqu'au 2026-12-17 · requête valable 5 min",
  "Change the text after the agent signed": "Modifier le texte après la signature de l'agent",
  "args digest no longer matches": "l'empreinte des arguments ne correspond plus",
  "Send to Carol instead of Bob": "Envoyer à Carol au lieu de Bob",
  "resource not in the grant": "ressource absente de l'autorisation",
  "Alice revokes the agent": "Alice révoque l'agent",
  "signed status lists the grant as revoked": "un statut signé indique l'autorisation révoquée",
  "Revocation status is stale": "Le statut de révocation est trop ancien",
  "older than max_age at --at": "plus ancien que max_age à --at",
  "Verify the request 6 minutes later": "Vérifier la requête 6 minutes plus tard",
  "past expires_at": "après expires_at",
  "The message text no longer matches the digest the agent signed. The server would send words the agent never asked for, so it refuses.":
    "Le texte du message ne correspond plus à l'empreinte signée par l'agent. Le serveur enverrait des mots que l'agent n'a jamais demandés : il refuse.",
  "Alice revoked the grant. Every request that relies on it is refused, by this server and by any auditor, whatever comes later.":
    "Alice a révoqué l'autorisation. Toute requête qui s'appuie dessus est refusée, par ce serveur comme par tout auditeur, quoi qu'il arrive ensuite.",
  "The grant names one chat: Bob's. A valid signature from the agent is not authority to write to Carol.":
    "L'autorisation désigne une seule conversation : celle de Bob. Une signature valide de l'agent ne lui donne pas le droit d'écrire à Carol.",
  "Two gaps, no defect. The first noted reason is reported.": "Deux manques, aucun défaut. Le premier motif relevé est indiqué.",
  "A request lives five minutes at most. Nothing is wrong with it, but it can no longer authorize anything: the agent must ask again.":
    "Une requête vit cinq minutes au plus. Elle n'a rien de faux, mais elle n'autorise plus rien : l'agent doit redemander.",
  "No revocation status recent enough to rule out that Alice revoked the agent. Not established until fresher evidence arrives.":
    "Aucun statut de révocation assez récent pour exclure qu'Alice ait révoqué l'agent. Non établi tant qu'une preuve plus fraîche n'arrive pas.",
  "The agent holds a fresh grant from Alice for this action, this chat and this server, and the text is exactly what it signed. The server still applies its own rules and asks Alice to confirm, and refuses the same request twice.":
    "L'agent détient une autorisation fraîche d'Alice pour cette action, cette conversation et ce serveur, et le texte est exactement celui qu'il a signé. Le serveur applique encore ses propres règles, demande à Alice de confirmer et refuse de traiter deux fois la même requête.",

  // playground: agreement
  "“Shared calendar access”, Alice via her agent and Bob": "« Accès partagé à l'agenda », Alice via son agent, et Bob",
  "rule unanimous · not_after 2027-06-30": "règle unanime · not_after 2027-06-30",
  "Edit the text after signing": "Modifier le texte après signature",
  "consents name another version": "les consentements désignent une autre version",
  "Agent signs outside its delegation": "L'agent signe hors de sa délégation",
  "leaf scope does not cover the consent": "la portée du dernier maillon ne couvre pas le consentement",
  "Alice revokes the delegation": "Alice révoque la délégation",
  "signed status lists the link as revoked": "un statut signé indique le maillon révoqué",
  "issued more than max_age before --at": "émis plus de max_age avant --at",
  "Bob has not signed yet": "Bob n'a pas encore signé",
  "a required consent is missing": "un consentement requis manque",
  "Verify after not_after": "Vérifier après not_after",
  "The text changed, so its content-derived version id changed. Both consents still name the old version: a signature never moves to new text.":
    "Le texte a changé, donc son identifiant de version, dérivé du contenu, a changé. Les deux consentements désignent toujours l'ancienne version : une signature ne se déplace jamais vers un nouveau texte.",
  "The agent consented beyond what Alice delegated. Authority can narrow at each hop, never grow.":
    "L'agent a consenti au-delà de ce qu'Alice lui a délégué. L'autorité peut se restreindre à chaque maillon, jamais s'étendre.",
  "Alice revoked the delegation her agent relied on. The consent is void, and it stays void whatever later evidence arrives.":
    "Alice a révoqué la délégation sur laquelle s'appuyait son agent. Le consentement est nul, et le reste quelle que soit la preuve qui arrive ensuite.",
  "No revocation status recent enough to rule out a revocation, so Alice's consent is not counted. Nothing is wrong yet: fresher evidence may settle it.":
    "Aucun statut de révocation assez récent pour exclure une révocation : le consentement d'Alice n'est pas compté. Rien n'est faux pour l'instant, une preuve plus fraîche peut trancher.",
  "Every participant must consent. The agreement stays PROPOSED until Bob signs; nothing is wrong with what is there.":
    "Chaque participant doit consentir. L'accord reste PROPOSED tant que Bob n'a pas signé ; ce qui est présent n'a rien de faux.",
  "Two gaps, no defect: Alice's delegation has no fresh status and Bob has not signed. The first noted reason is reported.":
    "Deux manques, aucun défaut : la délégation d'Alice n'a pas de statut frais et Bob n'a pas signé. Le premier motif relevé est indiqué.",
  "Still VALID: the agreement was established. The window says it has ended; whether to act on it now is the resource owner's decision.":
    "Toujours VALID : l'accord a bien été établi. La fenêtre indique qu'il est terminé ; agir dessus maintenant relève du propriétaire de la ressource.",
  "Every required consent is counted, the agent's authority is in scope and fresh, and every signature checks.":
    "Chaque consentement requis est compté, l'autorité de l'agent est dans sa portée et fraîche, et chaque signature est correcte.",
};
