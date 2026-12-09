# AnonymousDVCS

**Peer-to-peer version control with verifiable anonymous commits.**

Can you verify that a commit came from an authorized project member without learning which member signed it? AnonymousDVCS explores that question with a distributed version control system built in Go on top of libp2p.

*Final Degree Project · Universitat Autònoma de Barcelona · 2025–2026*

## How it works

Each peer keeps a local copy of the projects it belongs to. A project's membership is represented by a versioned set of public keys called a **ring**. Each commit references the membership version, or **epoch**, used to sign it.

```mermaid
flowchart TD
    A["Project member creates a commit"] --> B["Sign with the project's ring for that epoch"]
    B --> C["Send file content, then gossip the commit"]
    C --> D["Receiving peers verify the ring signature"]
    D -->|Valid| E["Add the commit to local history"]
    D -->|Invalid| F["Reject the commit"]
```

| Feature | How it works |
| --- | --- |
| **Anonymous commit signing** | A Rivest–Shamir–Tauman (RST) ring signature lets peers verify that one of the eligible keys signed the commit while keeping the signing key hidden within the ring. |
| **Distributed version history** | File content is stored as SHA-256-addressed blobs. Each file has a commit graph that supports branching and commits with multiple parents. Peers exchange commits and file content over libp2p. |
| **Collective membership changes** | Members can propose a new ring. Eligible members cast individually verifiable RSA-PSS votes. Once the proposal reaches the required quorum, a peer can activate the new membership epoch. |

The signature protects the signer's identity **within the ring**. Network metadata, timing, and file content can still give observers clues about authorship. Concurrent membership proposals are handled locally on a first-accepted basis. The project is an academic implementation for exploring these design choices.

## Try it locally

You’ll need Git and Docker with the Compose plugin. The included Compose file starts three peers on a shared Docker network.

```bash
git clone https://github.com/NikitaKochenov/AnonymousDVCS.git
cd AnonymousDVCS
docker compose up --build -d
docker exec node1 sh -c 'mkdir -p /data/blobs && echo "Hello from AnonymousDVCS" > /data/blobs/example.txt'
docker attach node1
```

At the interactive prompt, run `peers` to see the discovered nodes. The example uses indexes `0` and `1`. Use the actual indexes displayed by your instance. Connecting exchanges the peers' public keys, and `-1` includes the local node in the project.

```text
connect 0
connect 1
project create demo -1 0 1
sync 0
sync 1
file create demo example.txt "Add first version"
file log demo example.txt
```

From another terminal, attach to `node2` and inspect the same file history after synchronization.

```bash
docker attach node2
```

```text
project list
file log demo example.txt
```

Use `help` in the interactive prompt for the full command list. Detach with **Ctrl+P, then Ctrl+Q** to leave a node running. From your shell, run `docker compose down` when you’re done.

## Explore the implementation

- [Commit hashing and ring signatures](crypto.go)
- [Commit propagation](propagation.go) and [peer synchronization](sync.go)
- [Membership proposals and voting](proposal.go)
- [Interactive commands](repl.go)
