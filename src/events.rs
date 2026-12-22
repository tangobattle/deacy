//! What a connection has to say, in order, and the task that waits for it.

use std::collections::VecDeque;
use std::task::{Context, Poll, Waker};

use crate::{Event, State};

#[derive(Default)]
pub(crate) struct Events {
    queue: VecDeque<Event>,
    waiting: Option<Waker>,
    /// [`State::Closed`] was taken: there is nothing after it.
    over: bool,
}

impl Events {
    pub(crate) fn push(&mut self, event: Event) {
        self.queue.push_back(event);
        if let Some(waker) = self.waiting.take() {
            waker.wake();
        }
    }

    pub(crate) fn pop(&mut self) -> Option<Event> {
        let event = self.queue.pop_front()?;
        self.over |= event == Event::State(State::Closed);
        Some(event)
    }

    pub(crate) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Option<Event>> {
        if self.over {
            return Poll::Ready(None);
        }
        if let Some(event) = self.pop() {
            return Poll::Ready(Some(event));
        }
        self.waiting = Some(cx.waker().clone());
        Poll::Pending
    }
}
