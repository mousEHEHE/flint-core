//! The part of flint without UI: SSH and SFTP, the terminal emulator, the
//! vault and the account with sync. The desktop and mobile apps share it.

pub mod account;
mod agent_forward;
pub mod app;
pub mod certificate;
pub mod connection;
pub mod forward;
pub mod highlight;
pub mod local_shell;
pub mod local_time;
mod password_prompt;
pub mod ppk;
pub mod proxy_command;
pub mod remote_command;
pub mod root_sftp;
pub mod route;
pub mod session_log;
pub mod shell;
pub mod shell_setup;
pub mod snippet_variables;
pub mod ssh;
pub mod ssh_agent;
pub mod ssh_target;
pub mod term_emulator;
pub mod terminal_folder;
pub mod text_encoding;
pub mod tmux;
pub mod totp;
pub mod transfer_resume;
pub mod vault;
pub mod x11_forward;
