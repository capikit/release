package signing

import (
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/term"
)

// screen shows a work that takes a while. In front of a person it moves; in a
// pipe or in a log there are only plain lines.
type screen struct {
	out   io.Writer
	moves bool
	width func() int
}

func newScreen(f *os.File) *screen {
	fd := int(f.Fd())
	return &screen{out: f, moves: os.Getenv("TERM") != "dumb" && term.IsTerminal(fd), width: func() int {
		if w, _, err := term.GetSize(fd); err == nil && w > 0 {
			return w
		}
		return 80
	}}
}

func (s *screen) say(text string) { fmt.Fprintln(s.out, text) }

// paint is a colour, unless the person asked for none.
func paint(colour, text string) string {
	if os.Getenv("NO_COLOR") != "" {
		return text
	}
	return "\x1b[" + colour + "m" + text + "\x1b[0m"
}

const (
	green  = "32"
	red    = "31"
	accent = "36"
	faint  = "90"
)

// step shows doing until the work ends, and then done. What goes wrong is for who
// called to tell.
func (s *screen) step(doing, done string, work func() error) error {
	if !s.moves {
		s.say(doing + "...")
		err := work()
		if err == nil {
			s.say(done)
		}
		return err
	}
	began := time.Now()
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for i := 0; ; i++ {
			s.moving(i, doing, time.Since(began))
			select {
			case <-stop:
				fmt.Fprint(s.out, "\r\x1b[K")
				return
			case <-tick.C:
			}
		}
	}()
	err := func() error {
		defer func() { close(stop); <-stopped }() // also when the work breaks
		return work()
	}()
	if err != nil {
		s.say(paint(red, "✗") + " " + doing)
		return err
	}
	line := paint(green, "✓") + " " + done
	if took := time.Since(began); took >= time.Second {
		line += paint(faint, "  in "+took.Round(100*time.Millisecond).String())
	}
	s.say(line)
	return nil
}

var frames = []rune("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")

// moving is the line of now, always in the same place: it never takes two.
func (s *screen) moving(i int, doing string, took time.Duration) {
	note := ""
	if took >= 2*time.Second {
		note = "  " + took.Truncate(time.Second).String()
	}
	text := []rune(doing)
	if room := max(s.width()-3-len(note), 0); len(text) > room {
		text = text[:room]
	}
	fmt.Fprint(s.out, "\r\x1b[K"+paint(accent, string(frames[i%len(frames)]))+" "+string(text)+paint(faint, note))
}
