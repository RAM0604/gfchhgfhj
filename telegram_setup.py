"""
Rakshana 24/7 — Telegram One-Time Setup
Run this ONCE to authorize Telegram scanning.
After this, all scans will be REAL (not simulated).
"""
import asyncio
import os
from dotenv import load_dotenv

load_dotenv()

API_ID = os.getenv("TELEGRAM_API_ID", "")
API_HASH = os.getenv("TELEGRAM_API_HASH", "")
PHONE = os.getenv("TELEGRAM_PHONE", "")

print("=" * 50)
print("  RAKSHANA 24/7 — Telegram Setup")
print("=" * 50)
print()

if not API_ID or not API_HASH:
    print("ERROR: TELEGRAM_API_ID or TELEGRAM_API_HASH missing in .env")
    exit(1)

print(f"  API ID:  {API_ID}")
print(f"  Phone:   {PHONE}")
print()


async def setup():
    from telethon import TelegramClient

    session_path = os.path.join(os.path.dirname(__file__), "telegram_session")
    client = TelegramClient(session_path, int(API_ID), API_HASH)

    await client.connect()

    if await client.is_user_authorized():
        print("Already authorized! Telegram scanning is ACTIVE.")
        me = await client.get_me()
        print(f"  Logged in as: {me.first_name} ({me.phone})")
        await client.disconnect()
        return

    print("Step 1: Sending OTP to your Telegram app...")
    print(f"  Phone: {PHONE}")
    print()

    await client.send_code_request(PHONE)

    print("  OTP sent! Check your Telegram app now.")
    print()
    code = input("Step 2: Enter the OTP code you received: ").strip()

    try:
        await client.sign_in(PHONE, code)
        print()
        print("SUCCESS! Telegram is now authorized!")
        me = await client.get_me()
        print(f"  Logged in as: {me.first_name} ({me.phone})")
        print()
        print("  From now on, ALL Telegram scans will be REAL.")
        print("  Restart your Flask server to start real scanning.")
    except Exception as e:
        if "Two-steps verification" in str(e) or "password" in str(e).lower():
            print()
            pwd = input("Your account has 2FA. Enter your Telegram password: ").strip()
            await client.sign_in(password=pwd)
            print()
            print("SUCCESS! Telegram authorized with 2FA!")
        else:
            print(f"ERROR: {e}")

    await client.disconnect()


asyncio.run(setup())
