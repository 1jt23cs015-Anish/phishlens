import discord
import json

# Load Discord token from discord.json
with open("discord.json", "r") as f:
    config = json.load(f)

TOKEN = config["DISCORD_TOKEN"]

# Set up intents
intents = discord.Intents.default()
intents.message_content = True  # needed to read messages

# Create client
client = discord.Client(intents=intents)

@client.event
async def on_ready():
    print(f"Bot is online as {client.user}")

@client.event
async def on_message(message):
    # avoid replying to itself
    if message.author == client.user:
        return

    # simple response
    if message.content.lower() == "hello":
        await message.channel.send("Hello, I’m your PhishLens bot!")

# Run bot
client.run(TOKEN)
