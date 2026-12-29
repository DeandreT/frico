# Generated X resource ownership across display replacement

On an admitted Linux graphics worker with Python 3.12+, Bubblewrap, Xvfb, a C compiler
and XCB/XCB-RES development files, set `TMPDIR` to private scratch and run
`python3 -IB bringup/full/xres_owner.py`. The controller uses a temporary
directory outside `/tmp`, a fresh MIT cookie and a clean child environment.
Both generations and all actors share a new network namespace for abstract
sockets and a private `/tmp` tmpfs for X sockets and locks. The controller
checks both namespaces and the mount before starting any actor. It accepts no
display argument. Xvfb assigns the number through `-displayfd`; the second
server must claim that number itself. Read the decimal display number through
newline and pipe closure under one deadline. A failed launch stops the control.

One generated process creates an unmapped window and holds it unchanged.
A second process checks that exact window before and after an XRes 1.2
`QueryClientIds` local-PID query. It checks the returned client base against
the creator's setup reply and verifies its own window has a different owner.
Destroying the observer window exercises the missing-resource check:
[XRes resolves the client bits](https://github.com/mirror/xserver/blob/master/Xext/xres.c#L531-L556)
without requiring the supplied window to exist.

Both actors check the Linux Unix peer against the launched Xvfb before X
setup. The controller brackets the observation with child lifetimes and
start ticks. After the first server exits, the original client must observe
`POLLHUP` on its own XCB descriptor and survive. It explicitly opens a new
connection and creates a new resource on the replacement. Reused display
numbers, XIDs and client bases cannot carry ownership across generations.
The launcher exports only aggregate outcomes.

## Limits

This establishes X protocol use under controlled lifetimes. It measures
neither rendering nor spontaneous reconnection. Only the generated client
knows which connection it used; XRes PID alone cannot identify a particular
socket. A launcher-owned listening socket, proxy, inherited connection,
retained resource or ambiguous process generation can break the attribution
on another system. No sample proves that a missed connection never existed.
Separate queries are not atomic against an uncontrolled client.

Opening a display can start idle Xwayland or change its idle lifetime.
This control uses already running, dedicated Xvfb servers with reset disabled.
It does not observe Gamescope, establish the cause of an application exit,
or authorize probing a live seat.
