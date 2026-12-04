# Official Cowrie image (distroless, runs as user "cowrie", Python 3.11) + our legend and LLM hook.
FROM cowrie/cowrie:latest

# Config overrides (cowrie.cfg.dist is still read first)
COPY etc/cowrie.cfg  /cowrie/cowrie-git/etc/cowrie.cfg
COPY etc/userdb.txt  /cowrie/cowrie-git/etc/userdb.txt

# "Legend" files of db-backup-02 (content served for the fake filesystem)
COPY legend/ /cowrie/legend/

# LLM hook is loaded by Cowrie as an output plugin ([output_llmhook] in cowrie.cfg)
COPY plugins/llmhook.py /cowrie/cowrie-git/src/cowrie/output/llmhook.py
