"""Operator recovery for an uncertain upload using its existing Google session."""
import argparse
import server
import youtube_publishing as publishing

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument("post_id", help="Internal post ID from the team workspace")
parser.add_argument("--resume-existing-session", action="store_true", required=True,
                    help="Probe or resume only the saved upload session")
args=parser.parse_args()
server.init_db()
publishing.recover_job(server.db,args.post_id,server.now_iso)
print("Recovery completed. Check the job status and YouTube Studio.")
