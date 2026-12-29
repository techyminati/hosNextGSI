// Access tokens. There are no passwords and there is little enforcement: a token says who a program runs as,
// because programs and services ask. The kernel itself only tells a few accounts apart; everything else about
// the subject is in the token's identity (identity.hpp).
#pragma once
#include <initializer_list>
#include <memory>

#include "../object.hpp"
#include "identity.hpp"

namespace pn {

enum class Account : u8 { User, System, LocalService, NetworkService };  // User: also anyone else

struct Token : Object {
    Token() : Object(ObjType::Token) {}
    Account account = Account::User;
    bool impersonation = false;
    u8 level = 2;  // SECURITY_IMPERSONATION_LEVEL
    u64 enabled = 0;  // privileges, by their LUID
    u32 identity = 0;  // a record; 0 for the account as it usually is
    u64 id = 0;
    std::shared_ptr<Object> process;  // that runs with it, if it was opened there: its cell has the descriptor
};

std::shared_ptr<Token> make_token(u64 state);
// The parts that travel to another process, as one number.
u64 token_state(Object* token);
u64 sender_now(u8 level);  // as whom the thread sends, for a server that may act so far
constexpr u64 with_level(u64 state, u8 level) { return (state & ~(3ull << 5)) | u64(level & 3) << 5; }
u64 system_token_state();
u64 user_token_state();  // what the user's programs start with
std::shared_ptr<Token> process_token();  // the one this process runs with
void set_process_token(u64 state);
std::shared_ptr<Token> effective_token();  // the thread's, else the process's
bool only_identifies();                    // the thread's only says who somebody is: nothing opens with it
// Also tells user mode, in the TEB. Whoever the process may not act as becomes one that it may only ask about.
void set_thread_token(Thread& th, std::shared_ptr<Object> t);
std::shared_ptr<const Identity> identity_of(const Token& t);
// The app that wants something, if the program or whoever the thread acts for is one: nobody, one, or two of them.
std::vector<std::shared_ptr<const Identity>> apps_asking();

// What a security descriptor allows a token. generic: what the generic rights to read, write, execute and
// everything mean for the type of the object. self: whom PRINCIPAL_SELF (S-1-5-10) in the list stands for.
u32 generic_rights(u32 mask, const u32* generic);
u32 allowed_access(u64 sd, const Token& who, const u32* generic, const Sid* self = nullptr);

Sid account_sid(Account a);

}  // namespace pn
