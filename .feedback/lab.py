"""Run commands in the isolated Linux test environment configured for this exercise."""
from argparse import ArgumentParser
import json
from pathlib import Path
import sys
import time
import uuid

parser=ArgumentParser(description=__doc__)
parser.add_argument('--peers',type=int,choices=range(1,5),default=1)
parser.add_argument('--seconds',type=int,choices=range(1,241),default=90,metavar='1–240')
parser.add_argument('command',nargs='...')
args=parser.parse_args()
command=args.command[1:] if args.command[:1]==['--'] else args.command
if not command:
    parser.error('provide a command after --')
mailbox=Path(__file__).resolve().parents[1]/'.lab'
mailbox.mkdir(mode=0o700,exist_ok=True)
uid=uuid.uuid4().hex
tmp=mailbox/(uid+'.temporary')
tmp.write_text(json.dumps(dict(command=command,peers=args.peers,seconds=args.seconds)),encoding='utf-8')
tmp.rename(mailbox/(uid+'.request'))
result=mailbox/(uid+'.result')
deadline=time.monotonic()+args.seconds+1200
while time.monotonic()<deadline and not result.exists():
    time.sleep(0.3)
if not result.exists():
    raise SystemExit('Linux lab reply timed out. The local fixture may need service recovery.')
payload=json.loads(result.read_text())
for item in payload.get('peers',[]):
    if args.peers>1: print(f"peer {item['peer']}")
    print(item.get('stdout',''),end='')
    print(item.get('stderr',''),end='',file=sys.stderr)
if payload.get('error'):
    print(payload['error'],file=sys.stderr)
raise SystemExit(payload.get('code',1))
