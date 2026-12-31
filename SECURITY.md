# Security policy

netbrida holds the passwords of the devices of a network, so reports about it are welcome and come first.

## Reporting a vulnerability

Report it in private with [Report a vulnerability](https://github.com/inode64/netbrida/security/advisories/new), in the
Security tab of the repository, and not in a public issue. Include the version (`netbrida --version`), the type and
family of the device, the part of the configuration that matters without its credentials, and the steps to reproduce
it. A capture of a device holds passwords, tokens and addresses: take them out before you send it.

You will get an answer there, and the credit in the advisory if you want it.

## Supported versions

Fixes go into the latest release, and into the `main` branch until there is one. There are no maintenance branches.

## Where the passwords are

- They are in the configuration, `/etc/netbrida/netbrida.yaml`, or in the files that it names, in clear text on the
  machine that runs netbrida. netbrida refuses a file that its group or others can access, so only root and the owner
  of the file can read them.
- The output, the errors, the call log of the MCP server and the history show `<PASSWORD>`, `<TOKEN>` or `<COMMUNITY>`
  in their place. Values shorter than three bytes after trimming whitespace stay visible.
- JSON reports mask text values and dynamic keys before encoding. Fixed field names, numbers and booleans
  are preserved. If masking would give two keys the same name, the command fails before printing the object.
- An MCP client gets the answers of the functions and not the files. One that can also run commands on that machine
  with the same account can read them, so give its SSH key [nothing but the MCP server](README.md#mcp-server).
- The backups of the devices hold passwords and keys of those devices. Only their owner and root can read the files, and
  an MCP client needs the level `backup` to make or read one.

## What counts

- An MCP client that does more than its access level allows, or that learns about a device whose level is `none`.
- A password, token, SNMP community or key that ends up in an output, an error, a log or the history. The contents of a
  backup, for a client with the level `backup`, are the exception.
- A device, or someone who answers in its place, that makes netbrida run a command, write outside of its directories
  or send a password after an SSH key or a certificate that it had to refuse.

Many old devices only take HTTP, telnet or a certificate that nobody can verify, and netbrida manages them as they are.
Their passwords can be seen by someone on the same network. That is a [known limitation](README.md#configuration):
keep them on a management network that you trust.
