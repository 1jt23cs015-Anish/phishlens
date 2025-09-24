import discord
from detector import check_url
import csv
from datetime import datetime
import json

# Load Discord token from discord.json
with open("discord.json", "r") as f:
    config = json.load(f)

TOKEN = config["TOKEN"]
LOG_FILE = "url_log.csv"

intents = discord.Intents.default()
intents.message_content = True
client = discord.Client(intents=intents)

# Create CSV log file if not exists
try:
    with open(LOG_FILE, "x", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["timestamp", "user", "channel", "url", "result"])
except FileExistsError:
    pass

@client.event
async def on_ready():
    print(f"PhishLens Bot is online as {client.user}")

@client.event
async def on_message(message):
    if message.author == client.user:
        return

    words = message.content.split()
    for word in words:
        if word.startswith("http://") or word.startswith("https://"):
            result = check_url(word, message.content)
            await message.channel.send(f"🔍 Scanned URL: {word}\nResult: {result}")

            # Log scanned URL
            with open(LOG_FILE, "a", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow([
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    str(message.author),
                    str(message.channel),
                    word,
                    result
                ])

client.run(TOKEN)
