//! `se chief launch | resume | stop`: the Owner's controls for the Chief of
//! Staff's own process. The CLI route resolves the coordination home and its
//! Chief of Staff, then runs the ordinary agent launch or stop in the home's
//! scope, so these carry exactly those operations' inputs and replies.
use crate::ops::inputs::Validate;
use crate::ops::{AgentLaunch, AgentStop, LaunchReply, StopResult};
use schemars::JsonSchema;
use se_types::Result;
use serde::{Deserialize, Serialize};

macro_rules! control {
    ($input:ident($inner:ty), $output:ident($reply:ty)) => {
        #[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
        #[serde(transparent)]
        pub struct $input(pub $inner);
        impl Validate for $input {
            fn validate(&self) -> Result<()> {
                self.0.validate()
            }
        }
        #[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
        #[serde(transparent)]
        pub struct $output(pub $reply);
    };
}
control!(ChiefLaunch(AgentLaunch), ChiefLaunchOutput(LaunchReply));
control!(ChiefResume(AgentLaunch), ChiefResumeOutput(LaunchReply));
control!(ChiefStop(AgentStop), ChiefStopOutput(StopResult));
