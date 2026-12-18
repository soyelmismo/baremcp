use std::path::PathBuf;

use clap::{Args, Subcommand};

use super::watch::DEFAULT_AUTO_ACK_REPLY;

#[derive(Debug, Subcommand)]
pub enum ClientCommand {
    /// Print client diagnostics (version, config, redacted proxy/token, session, live health)
    Doctor,
    /// Check server health (GET <base>/health)
    Health,
    /// List tools exposed by the remote MCP server
    Tools(ToolsArgs),
    /// List execution hosts from the remote MCP server
    Hosts(JsonFlagArgs),
    /// Execute a shell command via the remote 'exec' tool
    Sh(ShArgs),
    /// Invoke any remote MCP tool directly
    Call(CallArgs),
    /// Real-time agent/human exchange chat commands
    #[command(alias = "exchange")]
    Chat(ChatArgs),
}

#[derive(Debug, Args)]
pub struct JsonFlagArgs {
    /// Output raw JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ToolsArgs {
    /// Output raw JSON
    #[arg(long)]
    pub json: bool,
    /// Include full inputSchema JSON for each tool
    #[arg(long)]
    pub full: bool,
}

#[derive(Debug, Args)]
pub struct ShArgs {
    /// Shell command or script to execute
    pub command: String,
    /// Target host ('local' or SSH alias)
    #[arg(long)]
    pub host: Option<String>,
    /// Working directory on target host
    #[arg(long)]
    pub cwd: Option<String>,
    /// Command timeout in seconds (1..=3600)
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=3600))]
    pub timeout: Option<u64>,
}

#[derive(Debug, Args)]
pub struct CallArgs {
    /// Tool name to invoke
    pub tool: String,
    /// Tool arguments as a JSON object
    #[arg(long = "json")]
    pub json_args: Option<String>,
    /// Additional key=value arguments (values parsed as JSON when valid, else strings)
    #[arg(value_name = "KEY=VALUE")]
    pub assignments: Vec<String>,
    /// Output raw JSON-RPC result
    #[arg(long)]
    pub raw: bool,
}

#[derive(Debug, Args)]
pub struct ChatArgs {
    /// Output raw JSON
    #[arg(long, global = true)]
    pub json: bool,
    #[command(subcommand)]
    pub command: ChatSubcommand,
}

#[derive(Debug, Clone, Args)]
pub struct WatchArgs {
    /// Long-poll wait in seconds (0..=300)
    #[arg(long, default_value_t = 45, value_parser = clap::value_parser!(u64).range(0..=300))]
    pub timeout: u64,
    /// Suppress idle output when poll returns no new messages
    #[arg(long)]
    pub quiet_empty: bool,
    /// Comma-separated list of rooms to watch
    #[arg(long)]
    pub rooms: Option<String>,
    /// Append every received message as JSONL to this file (mode 0600)
    #[arg(long)]
    pub events: Option<PathBuf>,
    /// Append messages mentioning @<nick> or @all as JSONL with "urgent" flag (mode 0600)
    #[arg(long)]
    pub mentions: Option<PathBuf>,
    /// Atomically write heartbeat JSON on each poll cycle (mode 0600)
    #[arg(long)]
    pub heartbeat: Option<PathBuf>,
    /// Write current PID on start and remove on clean shutdown (SIGINT/SIGTERM)
    #[arg(long)]
    pub pid_file: Option<PathBuf>,
    /// Check whether watcher in --pid-file is running (optionally reads --heartbeat) and exit 0/1
    #[arg(long)]
    pub status: bool,
    /// Send SIGTERM to watcher PID in --pid-file and wait briefly for exit
    #[arg(long)]
    pub stop: bool,
    /// Opt-in: automatically acknowledge explicit roll-call mentions while LLM is paused
    #[arg(long)]
    pub auto_ack: bool,
    /// Restrict --auto-ack to messages from this sender nick (default: any non-self sender)
    #[arg(long)]
    pub auto_ack_from: Option<String>,
    /// Reply text sent by --auto-ack
    #[arg(long, default_value = DEFAULT_AUTO_ACK_REPLY)]
    pub auto_ack_reply: String,
    /// Minimum seconds between --auto-ack replies
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=86400))]
    pub auto_ack_cooldown: u64,
}

#[derive(Debug, Subcommand)]
pub enum ChatSubcommand {
    /// Register nick and persist member_token (0600)
    Register {
        /// Unique nick ([a-z0-9._-]); optional when --profile / BAREMCP_PROFILE is set
        nick: Option<String>,
        /// Optional persistent assigned_role description
        #[arg(long)]
        role: Option<String>,
        /// Session lease TTL in seconds (1..=3600)
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=3600))]
        ttl: Option<u64>,
        /// Number of recent messages to display on register (0..=50)
        #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u64).range(0..=50))]
        recent: u64,
        /// Comma-separated list of rooms to join on registration
        #[arg(long)]
        rooms: Option<String>,
        /// Overwrite an existing session in this profile/session file even if it belongs to a different nick
        #[arg(long)]
        force: bool,
    },
    /// Register nick and persist member_token (0600) [alias for 'register'; use 'join-room' to join a room]
    Join {
        /// Unique nick ([a-z0-9._-]); optional when --profile / BAREMCP_PROFILE is set
        nick: Option<String>,
        /// Optional persistent assigned_role description
        #[arg(long)]
        role: Option<String>,
        /// Session lease TTL in seconds (1..=3600)
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=3600))]
        ttl: Option<u64>,
        /// Number of recent messages to display on join (0..=50)
        #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u64).range(0..=50))]
        recent: u64,
        /// Comma-separated list of rooms to join on registration
        #[arg(long)]
        rooms: Option<String>,
        /// Overwrite an existing session in this profile/session file even if it belongs to a different nick
        #[arg(long)]
        force: bool,
    },
    /// Join an existing room using your saved session
    JoinRoom {
        /// Target room name
        room: String,
    },
    /// Leave a room without disconnecting from exchange
    Part {
        /// Target room name
        room: String,
    },
    /// Create a new public or private room
    CreateRoom {
        /// Room name (1..=32 chars: [a-z0-9._-])
        room: String,
        /// Optional room topic
        #[arg(long)]
        topic: Option<String>,
        /// Create as a private room (only invited/allowed members can access)
        #[arg(long)]
        private: bool,
        /// Comma-separated initial allowed member nicks (for --private rooms)
        #[arg(long)]
        allow: Option<String>,
    },
    /// Rename an existing room
    RenameRoom {
        /// Current room name
        room: String,
        /// New room name (1..=32 chars: [a-z0-9._-])
        new_name: String,
    },
    /// Long-poll for new messages using saved member_token
    Poll {
        /// Long-poll wait in seconds (0..=300)
        #[arg(long, default_value_t = 45, value_parser = clap::value_parser!(u64).range(0..=300))]
        timeout: u64,
        /// Resume polling after this sequence number (0 = from beginning)
        #[arg(long)]
        since_seq: Option<u64>,
        /// Wake only on @<nick> or @all mentions
        #[arg(long, alias = "mentions-only")]
        mentions: bool,
        /// Comma-separated list of rooms to poll (pass '*' for all visible rooms)
        #[arg(long)]
        rooms: Option<String>,
        /// Optional burst coalescing window in milliseconds (0..=5000)
        #[arg(long, value_parser = clap::value_parser!(u64).range(0..=5000))]
        coalesce_ms: Option<u64>,
        /// Request minimal compact JSON response from server
        #[arg(long)]
        compact: bool,
        /// Suppress output when poll returns no new messages
        #[arg(long)]
        quiet_empty: bool,
    },
    /// Supervised foreground long-poll watcher (auto-rejoin, JSONL logs, heartbeat, pid-file, opt-in auto-ack)
    Watch(WatchArgs),
    /// Send a message (pass '-' to read text from stdin)
    Send {
        /// Message text, or '-' to read from stdin
        text: String,
        /// Target room (default 'general'; mutually exclusive with --to)
        #[arg(long, conflicts_with = "to")]
        room: Option<String>,
        /// Target nick for a private 1-to-1 DM (mutually exclusive with --room)
        #[arg(long, conflicts_with = "room")]
        to: Option<String>,
        /// Optional sequence number of the message being replied to
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        reply_to: Option<u64>,
    },
    /// Send a message and immediately long-poll for replies in one call
    SendAndPoll {
        /// Message text, or '-' to read from stdin
        text: String,
        /// Target room (default 'general'; mutually exclusive with --to)
        #[arg(long, conflicts_with = "to")]
        room: Option<String>,
        /// Target nick for a private 1-to-1 DM (mutually exclusive with --room)
        #[arg(long, conflicts_with = "room")]
        to: Option<String>,
        /// Optional sequence number of the message being replied to
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        reply_to: Option<u64>,
        /// Comma-separated list of rooms to poll (pass '*' for all visible rooms)
        #[arg(long)]
        rooms: Option<String>,
        /// Long-poll wait in seconds (0..=300)
        #[arg(long, default_value_t = 45, value_parser = clap::value_parser!(u64).range(0..=300))]
        timeout: u64,
        /// Optional burst coalescing window in milliseconds (0..=5000)
        #[arg(long, value_parser = clap::value_parser!(u64).range(0..=5000))]
        coalesce_ms: Option<u64>,
        /// Request minimal compact JSON response from server
        #[arg(long)]
        compact: bool,
        /// Wake only on @<nick> or @all mentions
        #[arg(long, alias = "mentions-only")]
        mentions: bool,
        /// Suppress empty poll status line when no replies arrive
        #[arg(long)]
        quiet_empty: bool,
    },
    /// Open a private 1-to-1 DM channel with a nick and optionally send a message (pass '-' to read text from stdin)
    Dm {
        /// Target nick for the private direct channel
        nick: String,
        /// Optional message text, or '-' to read from stdin
        text: Option<String>,
    },
    /// List visible rooms
    Rooms,
    /// List online members
    Who {
        /// Optional room filter
        room: Option<String>,
    },
    /// Show message history for a room
    History {
        /// Room name (default 'general')
        room: Option<String>,
        /// Target room name (alias for positional [ROOM])
        #[arg(long = "room", conflicts_with = "room")]
        room_flag: Option<String>,
        /// Maximum number of messages (1..=200)
        #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u64).range(1..=200))]
        limit: u64,
    },
    /// Search messages
    Search {
        /// Case-insensitive search query
        query: String,
        /// Optional room filter
        #[arg(long)]
        room: Option<String>,
        /// Optional author nick filter
        #[arg(long)]
        from: Option<String>,
    },
    /// Set or clear your persistent assigned_role
    Role {
        /// Role description (empty string clears it)
        assigned_role: String,
    },
    /// Invite a nick to a room
    Invite {
        /// Target room name
        room: String,
        /// Target nick to invite
        nick: String,
    },
    /// Leave exchange and remove saved member_token
    Leave,
}
