# varlink

Experimental features are subject to change or removal. Please
do provide feedback on them.

Tracking issue: <https://github.com/bootc-dev/bootc/issues/522>

## Overview

bootc offers a [varlink](https://varlink.org) interface, `containers.bootc`,
for programs that want to call it without parsing command output.

There is no daemon and no system-wide socket. The client starts its own
`bootc` process without arguments and passes it a connected socket, following
the systemd socket activation protocol. The process runs with the privileges
of the client, and exits when the client disconnects.

## Usage

`varlinkctl`, which is part of systemd, can start the process and make a call:

```
varlinkctl call exec:/usr/bin/bootc containers.bootc.GetStatus '{}'
```

This describes the methods, their replies and the errors:

```
varlinkctl introspect exec:/usr/bin/bootc containers.bootc
```

`GetStatus` returns the same object as `bootc status --json --format-version=1`,
which [host-v1.schema.json](host-v1.schema.json) describes.

## Compatibility

bootc can currently close the connection, without an error reply, when a call
has an unknown method or parameter. Check the interface description before using
something that an older bootc may lack.
