import discord

TOKEN = "MTQyMDQwMzkxNjM5NDMzNjI2OA.Ga3Rzb.ikUwulRkfkoBkDlpFRsfc7QsuMLT-bp73T5uzo" # paste your bot token

intents = discord.Intents.default()
intents.message_content = True  # needed to read messages
client = discord.Client(intents=intents)

@client.event
async def on_ready():
    print(f" Bot is online as {client.user}")

@client.event
async def on_message(message):
    # avoid replying to itself
    if message.author == client.user:
        return

    # simple response
    if message.content.lower() == "hello":
        await message.channel.send("Hello , I’m your PhishLens bot!")

client.run(TOKEN)
