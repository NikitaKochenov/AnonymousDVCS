# Bloque 5 — Proposals y Votación: Documento de Diseño

**Estado:** Final — referencia canónica para la implementación  
**Proyecto:** Sistema de control de versiones P2P anónimo (Go + libp2p)

---

## 1. Objetivo

Implementar un mecanismo de administración de grupo que permita proponer y votar cambios en la composición del `RingVersion` activo de un proyecto. El sistema debe ser tolerante a particiones de red, resistente a manipulación de archivos locales y consistente con el modelo gossip ya existente.

---

## 2. Estructura de datos

### 2.1 `ProposalSignature`

Firma individual de un miembro del ring actual. No anónima: la identidad del firmante es necesaria para contar el quórum.

```go
type ProposalSignature struct {
    PeerID    string `json:"peer_id"`
    Signature []byte `json:"signature"` // RSA-PSS sobre hash(ProposalCore)
}
```

### 2.2 `Proposal`

```go
type Proposal struct {
    ProjectID       string               `json:"project_id"`
    ValidVersion    RingVersion          `json:"valid_version"`    // RingVersion actualmente activa
    ProposedVersion RingVersion          `json:"proposed_version"` // Epoch = ValidVersion.Epoch + 1
    Signatures      []ProposalSignature  `json:"signatures"`       // Append-only, ordenadas por PeerID
    Threshold       int                  `json:"threshold"`        // floor(2n/3), n = len(ValidVersion.Members)
}
```

**Invariantes que el código debe mantener:**

- `ProposedVersion.Members` siempre ordenados alfabéticamente por `PeerID`
- `Signatures` siempre ordenadas alfabéticamente por `PeerID`
- `Threshold` = `(2 * len(ValidVersion.Members)) / 3` (división entera). Se calcula al crear y se verifica al recibir.

### 2.3 Mensaje firmado (`ProposalCore`)

Lo que se firma es el hash del proposal sin las firmas. Se serializa como JSON canónico del siguiente struct:

```go
type ProposalCore struct {
    ProjectID       string      `json:"project_id"`
    ValidVersion    RingVersion `json:"valid_version"`
    ProposedVersion RingVersion `json:"proposed_version"`
}
```

El algoritmo de firma es **RSA-PSS** usando la clave RSA ya presente en el `KeyRegistry`. No se usan ring signatures aquí: la identidad del votante es pública e intencionada.

**Proceso de firma:**
```
msg = SHA-256( JSON(ProposalCore) )
sig = RSA-PSS-Sign(privKey, msg)
```

---

## 3. Persistencia en disco

### 3.1 Nombre de archivo

```
PROPOSAL_<project_id>_<proposed_epoch>_<hash>.json
```

Donde `hash` es:

```
hash = SHA-256( JSON(ProposalCore) )[:16]  // primeros 8 bytes en hex = 16 chars
```

El hash identifica unívocamente la propuesta. Dos nodos que crean independientemente el mismo conjunto de miembros para el mismo epoch producirán el mismo hash y tratarán el archivo como idéntico.

**Ejemplo:** `PROPOSAL_myrepo_2_a3f7c291b4e80d12.json`

### 3.2 Semántica del archivo

- El archivo es la fuente de verdad para ese proposal en ese nodo.
- Las firmas son **append-only**: nunca se borran firmas del archivo.
- Si un nodo borra el archivo localmente, solo se perjudica a sí mismo. El resto de la red sigue circulando el proposal.
- No hay protección criptográfica del archivo en sí. La integridad se garantiza verificando cada firma individualmente al cargarlo.

### 3.3 Verificación al cargar

Al cargar un archivo de proposal (arranque o recepción por gossip), el nodo debe:

1. Verificar que `Threshold == floor(2 * len(ValidVersion.Members) / 3)`
2. Verificar cada `ProposalSignature`: que el `PeerID` pertenezca a `ValidVersion.Members` y que la firma RSA-PSS sea válida sobre `hash(ProposalCore)`
3. Descartar firmas inválidas silenciosamente (no rechazar el proposal entero)
4. Re-ordenar `Signatures` por `PeerID` (defensa ante archivos manipulados)

---

## 4. Comando REPL: `create proposal`

### Sintaxis

```
create proposal <project_id> <idx1,idx2,...>
```

Donde los índices hacen referencia a la lista numerada de peers conocidos (los que aparecen en `list peers`).

**Ejemplo:**
```
> create proposal myrepo 0,1,4
```

### Proceso interno

1. Resolver los índices a PeerIDs y buscar sus claves públicas en el `KeyRegistry`. Si alguna falta, abortar con error.
2. Construir `ProposedVersion`:
   - `Epoch = ValidVersion.Epoch + 1`
   - `Members` = lista de `{PeerID, RSAPubKey}` **ordenada alfabéticamente por PeerID**
3. Calcular `Threshold = (2 * len(ValidVersion.Members)) / 3`
4. Calcular `hash(ProposalCore)` y derivar el nombre de archivo
5. Firmar el proposal con la clave privada local (RSA-PSS)
6. Crear `Proposal` con `Signatures = [{PeerID: self, Signature: sig}]`
7. Persistir como `PROPOSAL_<id>_<epoch>_<hash>.json`
8. Hacer sync global antes de propagar (ver sección 6)
9. Propagar por gossip

---

## 5. Comando REPL: `vote`

### Activación

El comando `vote` no está disponible permanentemente en el REPL. Se activa temporalmente cuando llega un nuevo proposal por gossip al que el nodo aún no ha votado. El sistema imprime:

```
[proposal] New proposal for project 'myrepo' has arrived (epoch 2, hash a3f7c291b4e80d12).
           You have been temporarily enabled to use the 'vote' command.
           Type 'help' for usage details.
```

### Sintaxis

```
vote <hash>
```

### Proceso interno

1. Localizar el archivo `PROPOSAL_<project>_*_<hash>.json` en disco
2. Verificar que el nodo local pertenece a `ValidVersion.Members` (tiene derecho a voto)
3. Verificar que el nodo local NO está ya en `Signatures` (no votar dos veces)
4. Firmar con la clave privada local (RSA-PSS)
5. Añadir la firma a `Signatures`, mantener orden alfabético por PeerID
6. Persistir el archivo actualizado
7. Comprobar threshold (ver sección 7)
8. Propagar el archivo actualizado por gossip

### Condiciones de voto

- Solo pueden votar miembros de `ValidVersion.Members` (el ring actualmente válido)
- No es necesario ser miembro de `ProposedVersion.Members` para votar
- Si el nodo decide no votar, el proposal sigue circulando: recibe, hace merge de firmas y propaga igualmente (ver sección 6.2)

---

## 6. Propagación por gossip

### 6.1 Nuevo protocol ID

```go
proposalProtocolID = protocol.ID("/myapp/proposal/1.0.0")
```

Se registra en `main.go` junto al resto de handlers.

### 6.2 Comportamiento al recibir un proposal

Al llegar un proposal por gossip (`handleProposalStream`):

```
1. Parsear el JSON recibido
2. Verificar integridad: threshold correcto, firmas válidas (descartar inválidas)
3. Buscar en disco si existe PROPOSAL_<id>_<epoch>_<hash>.json
   a. Si NO existe:
      - Notificar al usuario (mensaje + activar comando vote)
      - Persistir el archivo tal cual (sin firma propia)
      - Propagar a los otros miembros conectados
   b. Si SÍ existe:
      - Calcular diff: firmas en el incoming que no están en el local
      - Si diff vacío: descartar silenciosamente, NO propagar
      - Si diff no vacío:
          * Hacer merge append-only (añadir firmas nuevas, mantener orden)
          * Persistir archivo actualizado
          * Comprobar threshold (ver sección 7)
          * Propagar el archivo actualizado
```

### 6.3 Orden pre-gossip: sync global

Antes de propagar un proposal (tanto al crearlo como al votar), el nodo debe completar un **sync global** con todos los peers conectados del proyecto. Esto garantiza que no haya commits pendientes de sincronizar antes de instaurar una nueva epoch.

Si el sync falla con algún peer, se propaga igualmente — no se puede bloquear el sistema por peers no disponibles.

### 6.4 Propagación en cascada (comportamiento esperado)

Cada vez que un nodo modifica el archivo (merge de firmas nuevas o añade su propia firma), lo propaga. Esto genera una cadena de propagaciones que converge rápidamente porque:

- Cuando todos tienen el mismo conjunto de firmas, el diff es vacío y nadie propaga
- La red se estabiliza sola

---

## 7. Aprobación del proposal (threshold alcanzado)

Después de cualquier modificación al archivo de proposal (merge entrante o voto propio), el nodo comprueba:

```
len(Signatures) >= Threshold
```

Si se cumple, **automáticamente**:

1. Añadir `ProposedVersion` a `project.RingVersions` en memoria
2. Actualizar `project.Members`:
   - Añadir peers presentes en `ProposedVersion.Members` que no estén en `Members`
   - Eliminar peers **no** presentes en `ProposedVersion.Members`
3. Persistir `state.json`
4. Imprimir notificación al usuario:
   ```
   [proposal] Proposal a3f7c291b4e80d12 for 'myrepo' has reached quorum.
              Epoch 2 is now active. Ring updated.
   ```
5. El archivo `.json` del proposal **no se borra**. Queda como registro histórico.

**Regla de desempate para proposals concurrentes:** El primero en alcanzar quórum en el nodo local gana. Si posteriormente llega un segundo proposal del mismo epoch con quórum, se ignora la actualización de RingVersion (ya existe un RingVersion con ese epoch). Los commits futuros usarán el epoch ganador.

---

## 8. Notificaciones al arrancar

Al arrancar (`loadState` en `main.go`), después de cargar el estado:

1. Escanear el directorio de datos en busca de archivos `PROPOSAL_*.json`
2. Para cada archivo encontrado:
   - Cargarlo y verificarlo
   - Comprobar si ya fue aprobado (existe en `project.RingVersions` el epoch propuesto) → si sí, ignorar
   - Comprobar si el nodo local tiene derecho a votar y no ha votado aún
   - Si pendiente de voto: notificar y activar comando `vote`
   - Si ya votó pero no alcanzó quórum: notificar estado actual

```
[startup] Pending proposal for 'myrepo' (epoch 2, hash a3f7c291b4e80d12): 3/5 signatures.
          Type 'vote a3f7c291b4e80d12' to cast your vote.
```

---

## 9. Archivos afectados

| Archivo | Cambios |
|---|---|
| `models.go` | Añadir `ProposalSignature`, `Proposal`, `ProposalCore` |
| `crypto.go` | Añadir `SignProposal`, `VerifyProposalSignature`, `HashProposalCore` |
| `propagation.go` | Añadir `handleProposalStream`, `propagateProposal` |
| `main.go` | Registrar `proposalProtocolID` y su handler; notificaciones en startup |
| `repl.go` | Añadir `create proposal` y `vote` (activación condicional) |
| `persistence.go` | Añadir carga/guardado de archivos `PROPOSAL_*.json` |
| `sync.go` | Exponer función de sync global para uso pre-gossip |

---

## 10. Lo que queda fuera del scope del Bloque 5

- Protección criptográfica del archivo `.json` en disco (deuda técnica aceptada)
- Revocación forzada sin conocimiento previo de identidad (problema social, no técnico)
- Expiración automática de proposals (a definir en bloques futuros si necesario)
- Integración de proposals en el `SyncMessage` general (viajan únicamente por su propio stream)
