;; C# media-playback signals — LOCATION only. Structural predicates only (#eq?/#any-of?); regex banned.
;; Python reports the first matched primitive as the mechanism.

;; using System.Media; / NAudio / WMPLib
(using_directive
  (qualified_name) @media_ns
  (#any-of? @media_ns "System.Media" "NAudio" "WMPLib")) @media

;; new SoundPlayer() / new WaveOut() / new WindowsMediaPlayer() / new AudioFileReader()
(object_creation_expression
  type: (identifier) @media_ctor
  (#any-of? @media_ctor
    "SoundPlayer" "WaveOut" "WaveOutEvent" "WindowsMediaPlayer" "AudioFileReader")) @media

;; SystemSounds.Beep.Play() etc.
(member_access_expression
  expression: (identifier) @media_obj
  (#any-of? @media_obj "SystemSounds")) @media
