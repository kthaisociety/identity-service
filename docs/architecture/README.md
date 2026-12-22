# Identity architecture explorer

The [system map](map.md) describes the IT-92 application snapshot at adf0d4e. App behavior describes the integration contract. [IT-146](proposal.md) remains a proposal. These pages also work as standalone Markdown on GitHub.

## Local viewer

From the repository root, install the renderer once and start the viewer with Node.js. The server only listens on loopback. The API, database and real credentials are unnecessary.

```sh
npm install --prefix docs/architecture/.local --no-package-lock --no-save --ignore-scripts mermaid@11.12.2
node docs/architecture/serve.mjs
```

Open [the overview](http://127.0.0.1:18046/) for a three-step example of signing in to Lucid. Expand a question or follow a link to a detailed diagram.

In the [full explorer](http://127.0.0.1:18046/#map), select a component, follow **Changes** to an issue item, or choose **Show IT-146 changes** to see the proposed caller and affected components in gold. Scroll inside a diagram, zoom or use **Fit**. Stop the foreground server with Ctrl+C.

## Browse the reference

- **Architecture** — [System map](map.md), [Inside Identity](components.md), [Endpoints & discovery](routes.md), [Data model](data.md)
- **Sign-in** — [Sign-in](login.md), [Browser & SSO](binding.md), [Accounts & roles](users.md)
- **Tokens** — [Code exchange](exchange.md), [Token renewal](refresh.md), [Access checks](status.md), [User information](userinfo.md), [Code replay](replay.md), [Logout & revocation](logout.md)
- **Operations** — [Service startup](startup.md), [Sign-in limits](limits.md), [Errors & recovery](errors.md), [Scheduled cleanup](cleanup.md), [Website import](import.md)
- **Evolution** — [Change history](history.md), [IT-146 · Deactivation](proposal.md)

## Updating a flow

1. Read the corresponding implementation, tests and decision records. Change the diagram and plain-language notes in the same review as the behavior. Keep examples free of credentials and personal information.
2. Maintain one current diagram per operation. Capture the reason for the change in [history](history.md) with a unique issue heading, a short summary and links to the affected Markdown files and PRs. These links generate the **Changes** shortcuts on each operation.
3. For an undecided design, use a separate proposal and label any [map overlay](impact.md). Once implemented, fold the behavior into the current views and keep the decision in history.
4. Register new pages and their source references in [catalog.mjs](catalog.mjs). Each diagram file uses one title, an introductory paragraph, one Mermaid block and level-two headings with one paragraph each. System map headings match node IDs. The source links use the reviewed application commit. Update the snapshot when reviewing a new revision.
5. Refresh after Markdown edits. Restart the server after changing the catalog. Check the diagrams against the code, including failure paths. The viewer does not infer behavior or release status from Git.

## Optional browser check

With the server running and Chrome installed, run the following in a second terminal. The documentation check is independent of the Go build and test workflow.

```sh
npm install --prefix docs/architecture/.local --no-package-lock --no-save --ignore-scripts mermaid@11.12.2 playwright-core@1.56.1
node docs/architecture/check.mjs
```

The check renders every diagram, checks local source paths, follows an issue back to its flow and exercises map selection, the overlay and mobile navigation. It cannot verify the meaning of the diagrams.
