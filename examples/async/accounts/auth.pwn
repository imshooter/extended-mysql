#if defined _ACCOUNTS_AUTH
    #endinput
#endif
#define _ACCOUNTS_AUTH

#include <SSI_Extra\async-dialog>
#include <SSI_Extra\async-mysql>
#include <SSI_Extra\inline-timers>
#include <SSI\hooks>

/**
 * Logging in and registering. When a player reaches class selection, their name is looked up in
 * `accounts`. A name with an account asks for its password, and a new name asks for one to register
 * with, then logs in. The passwords are hashed with Argon2id on the threads of the plugin. Every
 * answer waited for belongs to the player through `await<playerid>`, so what follows it never runs once
 * they left.
 *
 * Until they log in, players spectate, and their chat and spawn requests are refused. A player has
 * `AUTH_TIME` milliseconds and `AUTH_ATTEMPTS` wrong passwords before being kicked.
 */

/**
 * # Header
 */

#if !defined AUTH_ATTEMPTS
    #define AUTH_ATTEMPTS (3)
#endif

#if !defined AUTH_TIME
    #define AUTH_TIME (60000)
#endif

#if !defined AUTH_PASSWORD_MIN
    #define AUTH_PASSWORD_MIN (6)
#endif

#if !defined AUTH_PASSWORD_MAX
    #define AUTH_PASSWORD_MAX (64)
#endif

#define AUTH_KICK_DELAY (200)

static enum _:E_PLAYER_AUTH_DATA {
    E_PLAYER_AUTH_HASH[MYSQL_HASH_LENGTH],
    Timer:E_PLAYER_AUTH_TIMER,
    bool:E_PLAYER_AUTH_STARTED
};

static
    gPlayerAuth[MAX_PLAYERS][E_PLAYER_AUTH_DATA]
;

/**
 * # Events
 */

/**
 * @brief      A player registered an account, just before logging in to it.
 *
 * The return value is not used.
 *
 * @param      playerid   The player.
 * @param      accountid  The new account.
 */
event OnPlayerRegistered(playerid, DBID:accountid);

/**
 * # Internal
 */

static stock StopTimerInternal(playerid) {
    Timer_Stop(gPlayerAuth[playerid][E_PLAYER_AUTH_TIMER]);
    gPlayerAuth[playerid][E_PLAYER_AUTH_TIMER] = INVALID_TIMER_ID;
}

static stock KickInternal(playerid, const reason[] = "") {
    inline OnKick() {
        Kick(playerid);
    }

    StopTimerInternal(playerid);

    if (reason[0] != EOS) {
        SendClientMessage(playerid, 0xFF6347FF, "You were kicked: %s.", reason);
    }

    Timer_StartInline(EBC(playerid, using inline OnKick), AUTH_KICK_DELAY, 1);
}

static stock FinishInternal(playerid, DBID:accountid) {
    StopTimerInternal(playerid);
    gPlayerAuth[playerid][E_PLAYER_AUTH_HASH][0] = EOS;

    if (!LogPlayerIn(playerid, accountid)) {
        KickInternal(playerid);
    }
}

static stock AskPasswordInternal(playerid, DBID:accountid) {
    new
        name[MAX_PLAYER_NAME + 1],
        warning[64],
        answer[E_ASYNC_DIALOG],
        attempts = AUTH_ATTEMPTS
    ;

    GetPlayerName(playerid, name);

    while (attempts != 0) {
        new const
            response = await_arr(answer) Dialog_ShowPasswordAsync(playerid, "Log In", "{FFFFFF}Hello {98FB98}%s{FFFFFF},\nEnter the password of your account:%s", "Log In", "Leave", name, warning)
        ;

        if (!response) {
            KickInternal(playerid, "decided to leave");

            return;
        }

        new const
            match = await<playerid> MySQL_VerifyPasswordAsync(answer[E_ASYNC_DIALOG_INPUTTEXT], gPlayerAuth[playerid][E_PLAYER_AUTH_HASH])
        ;

        if (match) {
            FinishInternal(playerid, accountid);

            return;
        }

        --attempts;
        format(warning, sizeof (warning), "\n\n{FF0000}Wrong password. %i attempts left.", attempts);
    }

    KickInternal(playerid, "too many wrong passwords");
}

static stock AskNewPasswordInternal(playerid) {
    new
        name[MAX_PLAYER_NAME + 1],
        warning[64],
        answer[E_ASYNC_DIALOG]
    ;

    GetPlayerName(playerid, name);

    while (!(AUTH_PASSWORD_MIN <= strlen(answer[E_ASYNC_DIALOG_INPUTTEXT]) <= AUTH_PASSWORD_MAX)) {
        new const
            response = await_arr(answer) Dialog_ShowPasswordAsync(playerid, "Register", "{FFFFFF}Welcome {98FB98}%s{FFFFFF},\nEnter a password to register your account:%s", "Register", "Leave", name, warning)
        ;

        if (!response) {
            KickInternal(playerid, "decided to leave");

            return;
        }

        format(warning, sizeof (warning), "\n\n{FF0000}Enter a password of %i to %i characters.", AUTH_PASSWORD_MIN, AUTH_PASSWORD_MAX);
    }

    RegisterInternal(playerid, answer[E_ASYNC_DIALOG_INPUTTEXT]);
}

static stock RegisterInternal(playerid, const password[]) {
    new
        hash[MYSQL_HASH_LENGTH]
    ;

    new const
        hashed = await_str(hash)<playerid> MySQL_HashArgon2Async(password)
    ;

    if (!hashed) {
        KickInternal(playerid, "the password could not be secured");

        return;
    }

    new
        name[MAX_PLAYER_NAME + 1]
    ;

    GetPlayerName(playerid, name);

    new const
        error = await<playerid> MySQL_ThreadedQueryAsync(gDatabase, "INSERT INTO accounts (name, hash) VALUES (%q, %q)", name, hash)
    ;

    if (error != 0) {
        KickInternal(playerid, "the account could not be created");

        return;
    }

    new const
        DBID:accountid = DBID:Cache_GetInsertID()
    ;

    call OnPlayerRegistered(playerid, accountid);

    FinishInternal(playerid, accountid);
}

static stock StartInternal(playerid) {
    inline OnTimeout() {
        gPlayerAuth[playerid][E_PLAYER_AUTH_TIMER] = INVALID_TIMER_ID;
        KickInternal(playerid, "took too long to log in");
    }

    new
        name[MAX_PLAYER_NAME + 1]
    ;

    GetPlayerName(playerid, name);

    gPlayerAuth[playerid][E_PLAYER_AUTH_TIMER] = Timer_StartInline(EBC(playerid, using inline OnTimeout), AUTH_TIME, 1);

    new const
        error = await<playerid> MySQL_ThreadedQueryAsync(gDatabase, "SELECT id, hash FROM accounts WHERE name = %q LIMIT 1", name)
    ;

    if (error == -1) {
        KickInternal(playerid, "the database is unavailable");

        return;
    }

    if (error != 0) {
        KickInternal(playerid, "the account could not be read");

        return;
    }

    if (Cache_CountRows() == 0) {
        AskNewPasswordInternal(playerid);

        return;
    }

    new
        DBID:accountid
    ;

    Cache_GetValueNameInt(0, "id", _:accountid);
    Cache_GetValueName(0, "hash", gPlayerAuth[playerid][E_PLAYER_AUTH_HASH], MYSQL_HASH_LENGTH);

    AskPasswordInternal(playerid, accountid);
}

/**
 * # Calls
 */

hook OnPlayerConnect(playerid) {
    gPlayerAuth[playerid][E_PLAYER_AUTH_HASH][0] = EOS;
    gPlayerAuth[playerid][E_PLAYER_AUTH_TIMER] = INVALID_TIMER_ID;
    gPlayerAuth[playerid][E_PLAYER_AUTH_STARTED] = false;

    return 1;
}

hook OnPlayerDisconnect(playerid, reason) {
    StopTimerInternal(playerid);

    return 1;
}

hook OnPlayerRequestClass(playerid, classid) {
    if (IsPlayerLoggedIn(playerid)) {
        return 1;
    }

    TogglePlayerSpectating(playerid, true);

    if (gPlayerAuth[playerid][E_PLAYER_AUTH_STARTED]) {
        return 1;
    }

    gPlayerAuth[playerid][E_PLAYER_AUTH_STARTED] = true;
    StartInternal(playerid);

    return 1;
}

hook OnPlayerRequestSpawn(playerid) {
    return IsPlayerLoggedIn(playerid) ? 1 : ~0;
}

hook OnPlayerText(playerid, text[]) {
    return IsPlayerLoggedIn(playerid) ? 1 : ~0;
}
